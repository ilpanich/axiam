//! SurrealDB connection management.
//!
//! Uses the **HTTP engine** (`surrealdb::engine::remote::http`) rather than the
//! WebSocket engine. The HTTP engine is stateless per request — namespace,
//! database, and auth are sent on every request — so there is no long-lived
//! session that can be silently lost on an idle reconnect. This sidesteps
//! SurrealDB Rust SDK issue #5750 (Ws reconnect drops `use_ns`/`use_db`),
//! which caused a running server to return "not found" on records that exist
//! after the connection idled. AXIAM uses no live queries, so the WebSocket
//! engine bought us nothing but that failure mode.
//!
//! ## Root-token renewal (CORR-02)
//!
//! SurrealDB mints root signin JWTs with a fixed `DURATION FOR TOKEN`. Left
//! at the SDK default (`1h`), the HTTP engine's cached token expires mid-process
//! and every subsequent request 401s until the process restarts.
//! [`DbManager::connect`] spawns a background task that re-`signin`s the SAME
//! still-authenticated session at a fraction of the TTL (D-04,
//! [`re_signin_interval`]) — this succeeds because the cached token is still
//! valid when the request is sent (see [`DbManager::spawn_proactive_resignin`]
//! doc comment for why this must NOT call `invalidate()` first).
//!
//! [`DbManager::reconnect`] is the reactive "missed window" safety net for
//! when the proactive task didn't run in time. Per the SDK's HTTP transport,
//! a request on an ALREADY-expired handle — including `Signin`/`Invalidate`
//! themselves — is rejected before the RPC dispatcher ever runs, so recovery
//! there means building a brand-new connection, not resuscitating the stale
//! one in place. `health_check` classifies auth failures distinctly
//! ([`DbError::Unhealthy`], D-05) so the readiness probe alarms rather than
//! treating expired/invalid root credentials as an ordinary, possibly
//! transient query error.
//!
//! ## Session lifecycle (CQ-B48 closed by the DbPool, F2)
//!
//! Repositories no longer hold frozen `client_cloned()` snapshots. They bind a
//! LIVE [`crate::DbHandle`] over a slot of [`crate::DbPool`], which holds N
//! INDEPENDENT `Surreal<Client>` handles (not clones), each with its OWN
//! proactive re-signin and reconnect loop — the same D-04/PERF-04 machinery
//! this module implements, now spawned once per pooled handle instead of only
//! for the manager's single handle.
//! Every session a request can reach therefore belongs to a pooled handle that
//! is kept authenticated inside the root-token TTL and rebuilt on
//! expiry/poison, so the former restart-only ~4-week outage is gone. Binding a
//! live handle rather than a clone is what makes that rebuild actually reach
//! the repositories: a clone would keep them on the connection the reconnect
//! loop just evicted (see `handle.rs`). The
//! deliberately-un-renewed startup-snapshot `health_probe` that used to alarm
//! on that gap is removed; readiness is now established by [`crate::DbPool`]
//! probing its pooled handles (see [`DbManager::connect_handle`], the shared
//! per-handle connect+spawn path both [`DbManager`] and the pool build through).
//!
//! ## Reconnect loop, full-jitter backoff, poisoned-handle eviction (PERF-04)
//!
//! [`DbManager`]'s own handle is held behind a swappable
//! [`crate::DbHandle`] slot — an `Arc<ArcSwap<Surreal<Client>>>` (D-12), read
//! lock-free on the query hot path. A background task
//! ([`DbManager::spawn_reconnect_loop`]) polls health through the current
//! handle and, on [`DbError::Unhealthy`], runs a bounded retry loop using
//! [`reconnect_backoff_delay`]'s full-jitter exponential backoff (D-10/D-13 —
//! `uniform(0, min(base_ms * 2^n, ceiling_ms))`, the AWS-documented fix for
//! thundering-herd reconnect storms across replicas after a shared DB blip).
//! On a successful [`DbManager::reconnect`], the old (possibly poisoned)
//! handle is replaced under the write guard and dropped — never recycled or
//! returned to any caller again. On `reconnect_max_retries` exhaustion the
//! manager stays `Unhealthy` and keeps probing at the ceiling interval
//! forever; it never exits the process or crash-loops (D-11).

use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use serde::Deserialize;
use surrealdb::Surreal;
use surrealdb::engine::any::{Any as Client, connect as connect_any};
use surrealdb::opt::auth::Root;
use surrealdb::types::NotAllowedError;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::error::DbError;
use crate::handle::{DbSlot, new_slot};
use crate::metrics;

/// Cadence at which [`spawn_reconnect_loop`]'s background task polls
/// `health_check` while the connection is believed healthy. Independent of
/// the reconnect-retry backoff parameters below — this is just "how often do
/// we ask" during steady-state, not part of the D-10/D-13 backoff math.
const HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Token lifetime applied to the SurrealDB root user at startup. Represented
/// as a real `Duration` (not just a SurrealQL string literal) so the
/// `DEFINE USER ... DURATION FOR TOKEN` statement AND the proactive
/// re-signin cadence ([`re_signin_interval`]) derive from ONE source of
/// truth and can never drift apart. Four weeks comfortably outlives any
/// normal uptime even without renewal; the renewal mechanism above exists so
/// that ceiling is never actually load-bearing.
pub(crate) const ROOT_TOKEN_DURATION: Duration = Duration::from_secs(4 * 7 * 24 * 3600);

/// Configuration for connecting to SurrealDB.
///
/// `Debug` is hand-written and redacts `password` (T-132's follow-up, R-5).
/// The credential is read-write access to every tenant's data, and a derived
/// `Debug` puts it into any log line, panic message or error chain that
/// renders a configuration — the shape of the three CodeQL findings T-260
/// closed. `username` is kept: a connection failure is the commonest reason to
/// print this, and "which account" is the fact that answers it.
#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct DbConfig {
    /// Server address (e.g., `127.0.0.1:8000`).
    pub url: String,
    /// SurrealDB namespace.
    pub namespace: String,
    /// SurrealDB database name.
    pub database: String,
    /// Root username for authentication.
    pub username: String,
    /// Root password for authentication.
    pub password: String,
    /// Fraction of [`ROOT_TOKEN_DURATION`] at which the proactive re-signin
    /// task fires (D-04). Clamped to `0.05..=0.95` at use (see
    /// [`re_signin_interval`]) — never trusted un-clamped from config.
    /// Overridable via `AXIAM__DB__TOKEN_REFRESH_FRACTION` (D-20); default
    /// ~0.6 leaves a wide safety margin before the token actually expires
    /// while avoiding excessive re-signin traffic.
    pub token_refresh_fraction: f64,
    /// Base delay (milliseconds) for the reconnect loop's full-jitter
    /// exponential backoff (D-10/D-13, PERF-04): `capped = base_ms * 2^n`.
    /// Overridable via `AXIAM__DB__RECONNECT_BASE_MS`; default 250ms.
    pub reconnect_base_ms: u64,
    /// Ceiling (milliseconds) the exponential backoff never exceeds, and the
    /// interval the reconnect loop keeps probing at forever once
    /// `reconnect_max_retries` is exhausted (D-11). Overridable via
    /// `AXIAM__DB__RECONNECT_CEILING_MS`; default 30_000ms (30s).
    pub reconnect_ceiling_ms: u64,
    /// Number of exponential-backoff attempts before the reconnect loop
    /// gives up escalating and falls back to probing at the flat ceiling
    /// interval forever (D-11) — it never exits the process. Overridable via
    /// `AXIAM__DB__RECONNECT_MAX_RETRIES`; default 10.
    pub reconnect_max_retries: u32,
    /// Number of INDEPENDENT `Surreal<Client>` handles the [`crate::DbPool`]
    /// builds — each with its OWN router task, `reqwest` client (hence its own
    /// implicit TCP pool) and renewable signin session (NOT `.clone()`s of one
    /// handle). Overridable via `AXIAM__DB__POOL_SIZE`. DEFAULT `1` —
    /// byte-for-byte today's behavior (one handle, one funnel, one session):
    /// the safe-rollout default. `>1` is opt-in until F3 laptop data justifies
    /// a new default. A value of `0` is treated as `1`.
    pub pool_size: usize,
    /// Process-wide cap on concurrent in-flight DB ops across ALL pooled
    /// handles — the stampede bound, analogous to B1's `MAX_CONCURRENT_HASHES`
    /// Argon2id gate. Overridable via `AXIAM__DB__POOL_MAX_IN_FLIGHT`.
    /// DEFAULT `0` = **disabled/unbounded** (no semaphore is built and the
    /// checkout acquire-timeout path can never fire) — this preserves today's
    /// unbounded DB concurrency so the default config is a no-op behavior
    /// change. Set a positive value to enable the bound; F3 tunes it against
    /// real load. It must never be set below expected steady-state concurrency
    /// or it becomes a latency source.
    pub pool_max_in_flight: usize,
    /// How long [`crate::DbPool::checkout`] waits for a semaphore permit before
    /// returning the existing overload error (`AxiamError::ServiceUnavailable`
    /// → HTTP 503, B1's taxonomy). Only consulted when `pool_max_in_flight > 0`.
    /// Overridable via `AXIAM__DB__POOL_ACQUIRE_TIMEOUT_SECS`. DEFAULT `5`
    /// (matches B1's `hash_acquire_timeout_secs` so backpressure feels the same
    /// across the Argon2id gate and the DB pool).
    pub pool_acquire_timeout_secs: u64,
    /// TTL, in seconds, of the tenant / OAuth2 client / user record caches
    /// ([`crate::record_cache`]): the hot, read-only lookups of the token
    /// endpoints, UserInfo and session refresh. Default **5** — the same bound
    /// as the session-validation and decision caches. `0` disables them; every
    /// such lookup then reads the datastore. Overridable via
    /// `AXIAM__DB__RECORD_CACHE_TTL_SECS`.
    pub record_cache_ttl_secs: u64,
    /// Bound on the entries of each record cache. Overridable via
    /// `AXIAM__DB__RECORD_CACHE_MAX_ENTRIES`; default 10 000.
    pub record_cache_max_entries: usize,
    /// Which SDK protocol carries the queries ([`DbEngine`]). Overridable via
    /// `AXIAM__DB__ENGINE` (`http` or `ws`); default `http`.
    pub engine: DbEngine,
    /// With [`DbEngine::Ws`], the most time a REST request may take before it
    /// is answered `503` (`AXIAM__DB__WS_REQUEST_DEADLINE_SECS`, default 60;
    /// `0` = none).
    ///
    /// The WebSocket engine does not fail a query while it reconnects: the
    /// query waits for the connection to come back. The SDK offers no
    /// per-query timeout on its remote engines, so the bound is applied to the
    /// request instead — above the 30 s an SSF long poll may legitimately wait,
    /// and above the gRPC listener's own 30 s request timeout, so a healthy
    /// request never meets it. Used with [`DbEngine::Ws`] only.
    pub ws_request_deadline_secs: u64,
    /// The same bound with [`DbEngine::Http`] (H-114): a datastore that
    /// accepts a connection and never answers fails no query. Default 300;
    /// `0` imposes no bound.
    pub http_request_deadline_secs: u64,
}

/// The SDK protocol AXIAM's handles use.
///
/// `Http` (the default) is stateless per request — namespace, database and
/// token travel with every query — and fails fast when the server is down.
/// `Ws` keeps one connection per pooled handle, saving the per-request
/// authentication and parsing the HTTP engine pays (≈ 240–290 µs of server CPU
/// per round trip on SurrealDB 4.0.1); since SDK 4.0 it replays `use`/`signin`
/// on every reconnect, which is what AXIAM moved to HTTP to avoid (#5750).
/// Opt-in: see `claude_dev/db-query-optimization.md` §8.4.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbEngine {
    /// The HTTP engine (default).
    #[default]
    Http,
    /// The WebSocket engine (opt-in).
    Ws,
}

impl DbConfig {
    /// The SDK endpoint for [`Self::url`]: the URL itself when it names a
    /// scheme, otherwise `http://` or `ws://` in front of it per [`Self::engine`].
    #[must_use]
    pub fn endpoint(&self) -> String {
        if self.url.contains("://") {
            return self.url.clone();
        }
        let scheme = match self.engine {
            DbEngine::Http => "http",
            DbEngine::Ws => "ws",
        };
        format!("{scheme}://{}", self.url)
    }
}

impl std::fmt::Debug for DbConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbConfig")
            .field("url", &self.url)
            .field("namespace", &self.namespace)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("token_refresh_fraction", &self.token_refresh_fraction)
            .field("reconnect_base_ms", &self.reconnect_base_ms)
            .field("reconnect_ceiling_ms", &self.reconnect_ceiling_ms)
            .field("reconnect_max_retries", &self.reconnect_max_retries)
            .field("pool_size", &self.pool_size)
            .field("record_cache_ttl_secs", &self.record_cache_ttl_secs)
            .field("engine", &self.engine)
            .finish_non_exhaustive()
    }
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            url: "127.0.0.1:8000".into(),
            namespace: "axiam".into(),
            database: "main".into(),
            username: "root".into(),
            password: "root".into(),
            token_refresh_fraction: 0.6,
            reconnect_base_ms: 250,
            reconnect_ceiling_ms: 30_000,
            reconnect_max_retries: 10,
            // pool_size=1 + disabled cap ⇒ the pool is byte-for-byte today's
            // single-funnel, unbounded-concurrency behavior (the safe default).
            pool_size: 1,
            pool_max_in_flight: 0,
            pool_acquire_timeout_secs: 5,
            record_cache_ttl_secs: crate::record_cache::DEFAULT_RECORD_CACHE_TTL_SECS,
            record_cache_max_entries: crate::record_cache::DEFAULT_RECORD_CACHE_MAX_ENTRIES,
            engine: DbEngine::Http,
            ws_request_deadline_secs: 60,
            http_request_deadline_secs: 300,
        }
    }
}

/// Computes a full-jitter exponential backoff delay for reconnect attempt
/// `attempt` (1-indexed): `capped = min(base_ms * 2^(attempt-1), ceiling_ms)`,
/// then the returned delay is `uniform(0, capped)` — full jitter, the
/// AWS-documented fix for thundering-herd reconnect storms across replicas
/// after a shared DB blip (D-10/D-13, PERF-04). Mirrors CORR-03's
/// `webhook_consumer.rs` `base_ms`/`ceiling_ms` naming and `*2^n`
/// clamp-to-ceiling shape, but that backoff has NO jitter (27-RESEARCH.md
/// Pitfall 5) — this adds it.
///
/// Side-effect-free apart from RNG draw, so it's unit-testable without a
/// live server: assert the result is always in `[0, capped]`, never an exact
/// value (the delay is non-deterministic by design).
pub fn reconnect_backoff_delay(attempt: u32, base_ms: u64, ceiling_ms: u64) -> Duration {
    let exponent = attempt.saturating_sub(1);
    let capped = (base_ms as f64 * 2f64.powi(exponent as i32)).min(ceiling_ms as f64);
    let jittered_ms = rand::rng().random::<f64>() * capped;
    Duration::from_millis(jittered_ms as u64)
}

/// Returns the SurrealQL `DURATION FOR TOKEN` literal for the given TTL
/// (e.g. `Duration::from_secs(60)` -> `"60s"`). SurrealQL accepts a bare
/// `<n>s` duration literal, so no duration-string parser is needed — the
/// literal is derived FROM the `Duration`, never the reverse.
fn root_token_duration_surql_literal(ttl: Duration) -> String {
    format!("{}s", ttl.as_secs())
}

/// Parse a SurrealQL duration literal (`4w`, `1h30m`, `2419200s`) into a
/// [`Duration`].
///
/// `root_token_duration_surql_literal` deliberately only ever *emits* `<n>s`,
/// and its doc note that "no duration-string parser is needed" was true while
/// nothing read the value back. [`DbManager::extend_root_token_duration`] now
/// does — it asks what the TTL already is before overwriting the user — and
/// SurrealDB does not answer in the units it was given: a TTL written as
/// `2419200s` comes back from `INFO FOR ROOT` as `4w`.
///
/// Returns `None` for anything it does not fully understand, and the one caller
/// treats `None` as "redefine", so an unparsed literal costs a redefine rather
/// than a silently-wrong TTL.
fn parse_surql_duration(literal: &str) -> Option<Duration> {
    const UNITS: &[(&str, u64)] = &[
        // Longest first: `ms` must not be read as `m` followed by junk.
        ("ns", 0),
        ("us", 0),
        ("ms", 0),
        ("w", 7 * 24 * 3600),
        ("d", 24 * 3600),
        ("h", 3600),
        ("m", 60),
        ("s", 1),
    ];

    let mut rest = literal.trim();
    if rest.is_empty() {
        return None;
    }
    let mut total = Duration::ZERO;

    while !rest.is_empty() {
        let digits_end = rest.find(|c: char| !c.is_ascii_digit())?;
        if digits_end == 0 {
            return None;
        }
        let value: u64 = rest[..digits_end].parse().ok()?;
        rest = &rest[digits_end..];

        let (unit, secs) = UNITS.iter().find(|(u, _)| rest.starts_with(u))?;
        rest = &rest[unit.len()..];
        // Sub-second units contribute nothing to a token TTL measured in
        // seconds, and rounding them up would overstate it. They are accepted
        // (so `1h500ms` still parses) and ignored.
        total += Duration::from_secs(value.saturating_mul(*secs));
    }

    Some(total)
}

/// The `DURATION FOR TOKEN` currently defined for `username` on ROOT, or
/// `None` if it cannot be established.
///
/// `INFO FOR ROOT` answers with the *statements* that would recreate the root
/// definitions — `{ users: { axiam: "DEFINE USER axiam ON ROOT PASSHASH '...'
/// ROLES OWNER DURATION FOR TOKEN 4w, FOR SESSION NONE" } }` — so the value is
/// read back out of that text. Debug-formatted because `Value` does not
/// implement `Display`.
///
/// Every failure path returns `None`, and the caller reads `None` as "go ahead
/// and redefine". This function must never be the reason a TTL is left short.
async fn current_root_token_duration<C: surrealdb::Connection>(
    db: &Surreal<C>,
    username: &str,
) -> Option<Duration> {
    let mut resp = db.query("INFO FOR ROOT").await.ok()?;
    let info: surrealdb::types::Value = resp.take(0).ok()?;
    let rendered = format!("{info:?}");

    // Narrow to this user's statement before looking for the clause: a root
    // with several users would otherwise hand back whichever duration happened
    // to appear first.
    let start = rendered.find(&format!("DEFINE USER {username} ON ROOT"))?;
    let stmt = &rendered[start..];
    let stmt = &stmt[..stmt.find("FOR SESSION").unwrap_or(stmt.len())];

    let clause = "DURATION FOR TOKEN ";
    let at = stmt.find(clause)? + clause.len();
    let literal: String = stmt[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .collect();

    parse_surql_duration(&literal)
}

/// Interval between proactive re-signin attempts, computed against the
/// given TTL: `ttl * fraction`, with `fraction` clamped to a safe
/// `0.05..=0.95` band (D-04) regardless of what a misconfigured env var
/// supplies.
fn re_signin_interval_for(ttl: Duration, fraction: f64) -> Duration {
    Duration::from_secs_f64(ttl.as_secs_f64() * fraction.clamp(0.05, 0.95))
}

/// Manages a connection to SurrealDB over the stateless HTTP engine.
pub struct DbManager {
    /// SurrealDB client handle (HTTP engine), behind a swappable
    /// [`DbSlot`] (PERF-04, D-12) so the reconnect loop can atomically replace
    /// a poisoned/broken handle with a freshly-authenticated one — the old
    /// handle is dropped on swap and never recycled or returned to any
    /// caller again. `Arc`-shared (not cloned) with the proactive re-signin
    /// and reconnect-loop tasks — and with every [`crate::DbHandle`] bound to
    /// it — so all sides observe/refresh the SAME current handle (see module
    /// docs, Pitfall 2).
    db: DbSlot<Client>,
    /// Handle to the background proactive re-signin task (D-03/D-04),
    /// owned so it is explicitly droppable/abortable rather than a
    /// fire-and-forget detached task.
    refresh_handle: JoinHandle<()>,
    /// Handle to the background reconnect-loop task (D-10/D-11/D-12/D-13,
    /// PERF-04), owned for the same explicit-drop reason as
    /// `refresh_handle`.
    reconnect_handle: JoinHandle<()>,
}

impl DbManager {
    /// Connect to SurrealDB using the provided configuration.
    ///
    /// Authenticates as root and selects the configured namespace and database.
    /// With the HTTP engine these are stored on the client and re-sent on every
    /// request, so the selection cannot be silently lost on reconnect.
    ///
    /// Also spawns the proactive re-signin background task (D-03/D-04) that
    /// keeps this session authenticated well inside the root token's TTL.
    pub async fn connect(config: &DbConfig) -> Result<Self, surrealdb::Error> {
        Self::connect_with_ttl(config, ROOT_TOKEN_DURATION).await
    }

    /// Test-only entry point: identical to [`connect`](Self::connect) but
    /// with an explicit root-token TTL override, so an integration test can
    /// prove recovery from a REAL, short-lived token expiry without waiting
    /// four weeks. Production code should always use [`connect`](Self::connect),
    /// which always passes the fixed [`ROOT_TOKEN_DURATION`].
    pub async fn connect_with_ttl(
        config: &DbConfig,
        ttl: Duration,
    ) -> Result<Self, surrealdb::Error> {
        info!(
            url = %config.url,
            namespace = %config.namespace,
            database = %config.database,
            "Connecting to SurrealDB (HTTP engine)"
        );

        // SurrealDB mints root signin JWTs with a default `DURATION FOR TOKEN 1h`.
        // The HTTP engine caches that JWT and, once it expires, EVERY request 401s
        // (login → "invalid credentials"; audit/cleanup writes fail) until the
        // process restarts. Re-`signin` on an already-authenticated handle is itself
        // rejected with 401, so a background re-auth loop does NOT recover it.
        //
        // Fix: on a short-lived setup handle, extend the root user's token duration,
        // then open the real connection whose FRESH signin mints a long-lived token.
        // The proactive re-signin task spawned below then keeps that token from
        // ever actually reaching this extended TTL.
        Self::extend_root_token_duration(config, ttl).await;

        let (db, refresh_handle, reconnect_handle) = Self::connect_handle(config, ttl).await?;

        info!("Successfully connected to SurrealDB");

        Ok(Self {
            db,
            refresh_handle,
            reconnect_handle,
        })
    }

    /// Build ONE fully-independent, authenticated HTTP handle and spawn its
    /// per-handle proactive re-signin ([`spawn_proactive_resignin`]) and
    /// reconnect ([`spawn_reconnect_loop`]) tasks. This is the single shared
    /// "one live handle + its own D-04/PERF-04 lifecycle" path that both
    /// [`connect_with_ttl`](Self::connect_with_ttl) (the single-handle manager)
    /// and [`crate::DbPool`] (N handles) construct through — so a pooled handle
    /// is genuinely an independent connection with its own router task,
    /// `reqwest` client and renewable session, never a `.clone()` that shares
    /// one `Arc<inner>`.
    ///
    /// `pub(crate)` because the pool lives in a sibling module; the caller is
    /// responsible for running [`extend_root_token_duration`](Self::extend_root_token_duration)
    /// beforehand (idempotent, so once per process is enough even for N handles).
    pub(crate) async fn connect_handle(
        config: &DbConfig,
        ttl: Duration,
    ) -> Result<(DbSlot<Client>, JoinHandle<()>, JoinHandle<()>), surrealdb::Error> {
        let db = connect_any(config.endpoint()).await?;
        db.signin(Root {
            username: config.username.clone(),
            password: config.password.clone(),
        })
        .await?;
        db.use_ns(&config.namespace)
            .use_db(&config.database)
            .await?;

        let db = new_slot(db);
        let refresh_handle = Self::spawn_proactive_resignin(Arc::clone(&db), config, ttl);
        let reconnect_handle = Self::spawn_reconnect_loop(Arc::clone(&db), config.clone());
        Ok((db, refresh_handle, reconnect_handle))
    }

    /// How long a token of the configured user lives. Changes nothing. One hour,
    /// the engine's own default, when the user's definition does not say.
    pub(crate) async fn root_token_duration(
        config: &DbConfig,
    ) -> Result<Duration, surrealdb::Error> {
        let db = Self::reconnect(config).await?;
        let duration = current_root_token_duration(&db, &config.username).await;
        Ok(duration
            .filter(|duration| !duration.is_zero())
            .unwrap_or(Duration::from_secs(3600)))
    }

    /// Best-effort: redefine the root user with a long token duration so the
    /// connection's cached JWT does not expire mid-process. Failures are logged
    /// and ignored (the server still starts; it just reverts to the ~1h window).
    /// Idempotent — safe to run on every startup (and once per process is
    /// enough even when [`crate::DbPool`] builds N handles). `pub(crate)` so the
    /// pool module can run it once before constructing its handles.
    pub(crate) async fn extend_root_token_duration(config: &DbConfig, ttl: Duration) {
        let setup = match connect_any(config.endpoint()).await {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "token-duration setup: connect failed (continuing)");
                return;
            }
        };
        if let Err(e) = setup
            .signin(Root {
                username: config.username.clone(),
                password: config.password.clone(),
            })
            .await
        {
            warn!(error = %e, "token-duration setup: signin failed (continuing)");
            return;
        }
        // Ask before overwriting.
        //
        // `DEFINE USER OVERWRITE ... PASSWORD '...'` re-hashes the password with
        // a FRESH SALT, and SurrealDB signs root tokens against that hash — so
        // the statement invalidates every token already issued for this user.
        // Run unconditionally at every boot (which the doc comment above used to
        // call "idempotent"), it logs out every AXIAM process already connected
        // to the same datastore: start a second replica, or roll a deployment,
        // and the running ones 401 on every query from that moment.
        //
        // Measured, not theorised: a second server container against this
        // datastore took the first one from healthy to a 401 on every request
        // within five seconds, and it never recovered on its own.
        //
        // So do it only when it would actually change something. Anything this
        // cannot read — a query that fails, a shape it does not recognise, a
        // duration literal it cannot parse — falls through to the redefine,
        // which is the previous behaviour. Being wrong in that direction costs
        // a redefine; being wrong in the other direction would leave the TTL at
        // SurrealDB's ~1h default while the re-signin task waits weeks, which is
        // the original expiry bug.
        if let Some(existing) = current_root_token_duration(&setup, &config.username).await
            && existing >= ttl
        {
            info!(
                duration_secs = existing.as_secs(),
                "SurrealDB root token duration is already at least the configured TTL — \
                 not redefining the user (a redefine would invalidate every other \
                 replica's token)"
            );
            return;
        }

        // SurrealQL string-escape the password (single-quoted literal).
        let escaped_pass = config.password.replace('\\', "\\\\").replace('\'', "\\'");
        let define_user = format!(
            "DEFINE USER OVERWRITE {} ON ROOT PASSWORD '{}' ROLES OWNER \
             DURATION FOR TOKEN {}, FOR SESSION NONE",
            config.username,
            escaped_pass,
            root_token_duration_surql_literal(ttl)
        );
        match setup.query(define_user).await.and_then(|r| r.check()) {
            Ok(_) => info!(
                duration_secs = ttl.as_secs(),
                "Extended SurrealDB root token duration"
            ),
            Err(e) => warn!(error = %e, "token-duration setup: DEFINE USER failed (continuing)"),
        }
    }

    /// Spawn the proactive periodic re-signin task (D-03/D-04) that keeps
    /// this `DbManager`'s own SurrealDB session authenticated well inside
    /// the root token's TTL, so the cached JWT never actually reaches its
    /// expiry under normal operation.
    ///
    /// Re-signs the SAME `Arc`-shared session `db` refers to (not a
    /// `.clone()`d one) at each interval — this succeeds because the
    /// currently-cached token is still valid when the request is sent.
    /// Deliberately does NOT call `invalidate()` first: that request would
    /// itself carry the (still valid) auth header, so it buys nothing on
    /// this path, and calling it on an ALREADY-expired handle would itself
    /// 401 before clearing anything — see `26-RESEARCH.md` Pitfall 3
    /// (the reactive "missed window" safety net, [`DbManager::reconnect`],
    /// is a separate mechanism).
    fn spawn_proactive_resignin(
        db: DbSlot<Client>,
        config: &DbConfig,
        ttl: Duration,
    ) -> JoinHandle<()> {
        let interval = re_signin_interval_for(ttl, config.token_refresh_fraction);
        let username = config.username.clone();
        let password = config.password.clone();

        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                // Re-signin only mutates the SAME handle's server-side auth
                // state via a request (`&self`) — it does not need to swap
                // the handle itself, so loading the current handle is enough
                // here. The reconnect loop (spawn_reconnect_loop) is the ONLY
                // task that ever stores a replacement handle (D-12).
                let current = db.load_full();
                match current
                    .signin(Root {
                        username: username.clone(),
                        password: password.clone(),
                    })
                    .await
                {
                    // T-26-02-01: never log the token/JWT/password — only the
                    // outcome (ok/err) and non-secret context.
                    Ok(_) => info!("Proactive SurrealDB root re-signin succeeded"),
                    Err(e) => warn!(
                        error = %e,
                        "Proactive SurrealDB root re-signin failed (a reactive \
                         reconnect path is the safety net for a fully-missed window)"
                    ),
                }
            }
        })
    }

    /// Reactive reconnect seam (D-03) — the "missed window" safety net for
    /// when the proactive re-signin task above did not run in time and the
    /// cached token has ALREADY expired.
    ///
    /// Builds a BRAND-NEW `connect_any(config.endpoint())` connection with its own
    /// fresh session and signs in on it, rather than attempting
    /// `invalidate()`+`signin()` on the stale handle: every request on an
    /// already-401ing handle — including `Signin`/`Invalidate` themselves —
    /// carries the stale cached auth header and is rejected by the HTTP
    /// engine's transport-level status check before the RPC dispatcher ever
    /// runs (see module docs).
    ///
    /// This is intentionally a single-attempt primitive — [`spawn_reconnect_loop`]
    /// (PERF-04) wraps a full jittered-backoff reconnect loop and
    /// poisoned-connection eviction around this.
    pub async fn reconnect(config: &DbConfig) -> Result<Surreal<Client>, surrealdb::Error> {
        let db = connect_any(config.endpoint()).await?;
        db.signin(Root {
            username: config.username.clone(),
            password: config.password.clone(),
        })
        .await?;
        db.use_ns(&config.namespace)
            .use_db(&config.database)
            .await?;
        Ok(db)
    }

    /// Background reconnect loop (D-10/D-11/D-12/D-13, PERF-04): polls
    /// health through the current handle, and on
    /// `DbError::Unhealthy` runs a bounded, full-jitter exponential-backoff
    /// retry loop calling [`DbManager::reconnect`]. On success, the old
    /// handle is atomically stored into the slot (D-12 —
    /// the poisoned handle is dropped right there and never recycled or
    /// returned to any caller again) and health polling resumes at the
    /// normal cadence.
    ///
    /// On `reconnect_max_retries` exhaustion, the manager stays `Unhealthy`
    /// (so `/ready` sheds traffic) and this task falls back to probing at
    /// the flat `reconnect_ceiling_ms` interval FOREVER — it never
    /// `break`s/`return`s out of the outer loop and never exits the process
    /// or crash-loops (D-11). A later successful reconnect at that cadence
    /// still swaps the handle and flips health back to `Ok` with no process
    /// restart.
    fn spawn_reconnect_loop(db: DbSlot<Client>, config: DbConfig) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(HEALTH_POLL_INTERVAL).await;

                let is_unhealthy = {
                    let current = db.load_full();
                    let outcome = current
                        .query("RETURN 1")
                        .await
                        .map_err(Self::classify_query_error)
                        .and_then(|r| r.check().map_err(Self::classify_query_error));
                    matches!(outcome, Err(DbError::Unhealthy(_)))
                };

                if !is_unhealthy {
                    continue;
                }

                warn!(
                    "DbManager: connection detected Unhealthy — entering bounded \
                     full-jitter reconnect retry loop"
                );

                let mut reconnected = false;
                let mut attempt: u32 = 1;
                while attempt <= config.reconnect_max_retries {
                    let delay = reconnect_backoff_delay(
                        attempt,
                        config.reconnect_base_ms,
                        config.reconnect_ceiling_ms,
                    );
                    tokio::time::sleep(delay).await;

                    match Self::reconnect(&config).await {
                        Ok(fresh) => {
                            db.store(Arc::new(fresh));
                            info!(attempt, "DbManager reconnect succeeded — handle swapped");
                            reconnected = true;
                            break;
                        }
                        Err(e) => {
                            warn!(error = %e, attempt, "DbManager reconnect attempt failed");
                            attempt += 1;
                        }
                    }
                }

                if reconnected {
                    continue;
                }

                warn!(
                    max_retries = config.reconnect_max_retries,
                    "DbManager: reconnect retries exhausted — staying Unhealthy and \
                     probing at the ceiling interval forever (never exiting)"
                );
                loop {
                    tokio::time::sleep(Duration::from_millis(config.reconnect_ceiling_ms)).await;
                    match Self::reconnect(&config).await {
                        Ok(fresh) => {
                            db.store(Arc::new(fresh));
                            info!(
                                "DbManager reconnect succeeded after exhaustion — handle \
                                 swapped, resuming normal health polling"
                            );
                            break;
                        }
                        Err(e) => {
                            warn!(
                                error = %e,
                                "DbManager: ceiling-interval reconnect probe still failing"
                            );
                        }
                    }
                }
            }
        })
    }

    /// Returns an owned clone of the CURRENT SurrealDB client handle, read
    /// through the swappable slot (D-12, PERF-04) — a successful
    /// reconnect-loop swap is observed by the very next call. Kept `async`
    /// for call-site compatibility; the slot read itself is lock-free.
    ///
    /// Callers may further `.clone()` the returned value to obtain an
    /// additional handle sharing this handle's `Arc<inner>` (same router +
    /// `reqwest` client). Production composition no longer uses this to fan out
    /// repositories — that path is now [`crate::DbPool::handle_for_repo`], which
    /// hands out INDEPENDENT, renewable pooled handles as LIVE
    /// [`crate::DbHandle`] references (see the module-doc "Session lifecycle"
    /// section). This accessor is retained for the single-handle
    /// [`DbManager`] and its resilience tests. Note the value it returns is a
    /// SNAPSHOT: it does not follow later swaps, which is why repositories
    /// bind a [`crate::DbHandle`] instead.
    pub async fn client_cloned(&self) -> Surreal<Client> {
        // F1 instrumentation (zero behavior change): count how many handles are
        // handed out. Under the current single-router architecture every clone
        // shares the SAME dispatcher/`reqwest::Client`, so this counter directly
        // quantifies the single-funnel fan-in the F2 pool will replace.
        metrics::record_handle_checkout();
        (*self.db.load_full()).clone()
    }

    /// Verify the database connection is alive and queries succeed.
    ///
    /// With the HTTP engine the namespace/database are sent on every request,
    /// so a successful query inherently proves the connection routes to the
    /// configured target — there is no "wrong session" state to detect (the
    /// failure mode the previous WebSocket-based `session::ns()` check tried to
    /// catch no longer exists).
    ///
    /// An authentication failure (expired token, revoked/invalid root
    /// credentials — D-05) classifies distinctly as [`DbError::Unhealthy`]
    /// rather than a bare query error, so the readiness probe alarms.
    ///
    /// Reads the CURRENT handle through the swappable slot (D-12,
    /// PERF-04) — a successful reconnect-loop swap flips this back to `Ok`
    /// without a process restart.
    pub async fn health_check(&self) -> Result<(), DbError> {
        let current = self.db.load_full();
        // F1 instrumentation (zero behavior change): the health probe is a real
        // query through the `axiam-db` boundary, so route it through the
        // in-flight gauge + latency wrapper. `instrument_query` is a transparent
        // passthrough — it awaits exactly this future and returns its output.
        let result = metrics::instrument_query("health_check.manager", current.query("RETURN 1"))
            .await
            .map_err(Self::classify_query_error)?;
        // Surface any statement-level error (HTTP returns 200 even on SQL error).
        result.check().map_err(Self::classify_query_error)?;
        Ok(())
    }

    /// Classify a query/check failure into a [`DbError`], distinguishing an
    /// authentication problem — expired token, invalidated session, or a
    /// genuinely revoked/invalid root credential (ANY `NotAllowed(Auth(..))`
    /// variant, not just token expiry, per T-26-02-02/D-05) — from an
    /// ordinary query error.
    ///
    /// Side-effect-free and public so it can be unit-tested directly against
    /// a synthetic `surrealdb::Error` without a live server.
    pub fn classify_query_error(err: surrealdb::Error) -> DbError {
        if matches!(err.not_allowed_details(), Some(NotAllowedError::Auth(_))) {
            return DbError::Unhealthy(err.to_string());
        }
        if is_transport_auth_rejection(&err) {
            return DbError::Unhealthy(err.to_string());
        }
        DbError::Surreal(err)
    }

    /// Interval between proactive re-signin attempts against the fixed
    /// [`ROOT_TOKEN_DURATION`]: `ROOT_TOKEN_DURATION * fraction`, with
    /// `fraction` clamped to `0.05..=0.95` (D-04). Public so the derivation
    /// can be asserted directly in `connection_resilience_test.rs` without a
    /// live server.
    pub fn re_signin_interval(fraction: f64) -> Duration {
        re_signin_interval_for(ROOT_TOKEN_DURATION, fraction)
    }
}

/// Whether a SurrealDB error is the HTTP engine's way of saying "this handle's
/// credentials are no longer accepted".
///
/// The statement-level `NotAllowed(Auth(..))` shape that
/// [`DbManager::classify_query_error`] checks first is what the **WebSocket**
/// engine produces. AXIAM runs the **HTTP** engine (Phase 13), and there the
/// server answers `401` at the transport, before any SurrealQL response exists.
/// So on the engine actually deployed, the one error that must reach the
/// reconnect loop arrived looking like an ordinary query failure. The loop never
/// ran, and a process whose root token had been invalidated served 401s until
/// somebody restarted it. That is not hypothetical: **every AXIAM boot used to
/// run `DEFINE USER OVERWRITE … ON ROOT`** (see
/// [`DbManager::extend_root_token_duration`], which now asks first), which
/// re-salts the password hash and invalidates every token already issued for
/// that user — so starting a second replica, or a rolling deploy, wedged the
/// replicas already running.
///
/// **Matched on the message, and only on the message.** The obvious structured
/// predicate is wrong: the SDK's `From<reqwest::Error>` builds
/// `ErrorDetails::Connection(ConnectionFailed)`, but the error that actually
/// arrives here does not come through it. Reproduced against a live server
/// (`a_redefined_root_user_classifies_as_unhealthy_on_the_http_engine`), it is:
///
/// ```text
/// Error { code: -32000,
///         message: "HTTP status client error (401 Unauthorized) for url (…/rpc)",
///         details: Internal, cause: None }
/// ```
///
/// `Internal` is the enum's forward-compatibility catch-all, so it says nothing
/// and `connection_details()` returns `None`. A first version of this fix keyed
/// on `Connection`, passed a unit test built from that assumption, and changed
/// nothing at all on the running stack. The status code is genuinely
/// unreachable through this conversion; the message is the only signal there is.
///
/// The full reqwest phrase is matched rather than a bare `"401"`, so a query
/// error that happens to mention the number cannot be mistaken for one — and
/// only `401`/`403`, because those mean this handle's bearer token will never be
/// accepted again, which a reconnect fixes. A timeout or a refused connection
/// says nothing about the handle's credentials and is left to ordinary retry,
/// so that a network blip does not tear down and rebuild every pooled
/// connection.
fn is_transport_auth_rejection(err: &surrealdb::Error) -> bool {
    let msg = err.to_string();
    msg.contains("HTTP status client error (401 Unauthorized)")
        || msg.contains("HTTP status client error (403 Forbidden)")
}

impl Drop for DbManager {
    fn drop(&mut self) {
        // Explicitly stop both background tasks rather than leaving them
        // detached — in production `DbManager` lives for the process
        // lifetime so this rarely runs, but it keeps tests (which may
        // construct several `DbManager`s) from leaking background tasks.
        self.refresh_handle.abort();
        self.reconnect_handle.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D-10/D-13: the delay must never exceed `capped`, across several
    /// attempts (never assert an exact value — full jitter is
    /// non-deterministic by design, RESEARCH Pitfall 5).
    #[test]
    fn reconnect_backoff_delay_never_exceeds_capped() {
        let base_ms = 250u64;
        let ceiling_ms = 30_000u64;
        for attempt in 1..=12u32 {
            let capped = (base_ms as f64 * 2f64.powi((attempt - 1) as i32)).min(ceiling_ms as f64);
            for _ in 0..50 {
                let delay = reconnect_backoff_delay(attempt, base_ms, ceiling_ms);
                assert!(
                    delay.as_millis() as f64 <= capped,
                    "attempt {attempt}: delay {delay:?} exceeded capped {capped}ms"
                );
            }
        }
    }

    /// The exponential term must clamp to `ceiling_ms` once
    /// `base_ms * 2^(attempt-1)` would otherwise exceed it — otherwise a
    /// large attempt count would produce an unbounded delay.
    #[test]
    fn reconnect_backoff_delay_clamps_to_ceiling_for_large_attempts() {
        let base_ms = 250u64;
        let ceiling_ms = 30_000u64;
        for _ in 0..50 {
            let delay = reconnect_backoff_delay(20, base_ms, ceiling_ms);
            assert!(
                delay.as_millis() as u64 <= ceiling_ms,
                "expected delay clamped to ceiling {ceiling_ms}ms, got {delay:?}"
            );
        }
    }

    /// Over many samples the delay must actually vary (full jitter =
    /// `uniform(0, capped)`, not a fixed deterministic value) — proves the
    /// jitter is real, not accidentally collapsed to a constant.
    #[test]
    fn reconnect_backoff_delay_spans_a_range_not_a_fixed_value() {
        let base_ms = 250u64;
        let ceiling_ms = 30_000u64;
        let attempt = 8; // capped = min(250 * 2^7, 30_000) = 30_000 (already at ceiling)
        let samples: Vec<u128> = (0..200)
            .map(|_| reconnect_backoff_delay(attempt, base_ms, ceiling_ms).as_millis())
            .collect();
        let min = *samples.iter().min().unwrap();
        let max = *samples.iter().max().unwrap();
        assert!(
            max > min,
            "expected the 200 sampled delays to span a range, but all were {min}ms \
             (full jitter must not collapse to a fixed value)"
        );
    }

    /// D-12 proof: after a slot store replaces the handle, a reader
    /// observes ONLY the new handle — the old (poisoned) handle is never
    /// recycled or returned again.
    ///
    /// Constructing a real `Surreal<Client>` (HTTP engine) always performs a
    /// live network health-check at connect time (see
    /// `engine::remote::http::native::create_client`), so this test proves
    /// the swap/eviction MECHANISM — the exact [`DbSlot`] load/store
    /// pattern [`DbManager`] and [`spawn_reconnect_loop`] use — against the embedded `kv-mem` engine instead, per
    /// 27-RESEARCH.md Open Question 3 ("treat poisoned-connection testing
    /// primarily as a unit-level proof of the swap/eviction, not a real
    /// network-fault simulation"). Two independent in-memory instances stand
    /// in for an "old" (poisoned) and a "new" (freshly reconnected) handle;
    /// each carries a distinguishing marker row so cross-contamination would
    /// be observable.
    #[tokio::test]
    async fn poisoned_handle_is_evicted_and_never_returned_after_swap() {
        use surrealdb::engine::local::{Db, Mem};

        async fn new_marked_db(marker: &str) -> Surreal<Db> {
            let db = Surreal::new::<Mem>(()).await.expect("in-memory connect");
            db.use_ns("test").use_db("test").await.expect("use ns/db");
            db.query(format!("CREATE marker SET value = '{marker}'"))
                .await
                .and_then(|r| r.check())
                .expect("seed marker row");
            db
        }

        async fn read_marker_values(db: &Surreal<Db>) -> Vec<String> {
            let mut result = db
                .query("SELECT VALUE value FROM marker")
                .await
                .and_then(|r| r.check())
                .expect("read marker rows");
            result.take(0).expect("deserialize marker values")
        }

        let old_db = new_marked_db("old-poisoned").await;
        let handle = new_slot(old_db);

        // Pre-swap: the current handle is observably the "old" one.
        {
            let pre_swap = handle.load_full();
            let values = read_marker_values(&pre_swap).await;
            assert_eq!(values, vec!["old-poisoned".to_string()]);
        }

        // Simulate a successful reconnect: build a fresh handle and store it
        // into the slot, exactly as spawn_reconnect_loop does
        // (`db.store(Arc::new(fresh))`) — the old handle is dropped here.
        let new_db = new_marked_db("new-fresh").await;
        handle.store(Arc::new(new_db));

        // Post-swap: every subsequent reader observes ONLY the new handle.
        let post_swap = handle.load_full();
        let values = read_marker_values(&post_swap).await;
        assert_eq!(
            values,
            vec!["new-fresh".to_string()],
            "the old (poisoned) handle must never be observed after the swap (D-12)"
        );
    }

    // -- parse_surql_duration -------------------------------------------------
    //
    // The reason this parser exists: the TTL is WRITTEN as `2419200s` and
    // SurrealDB reads it back as `4w`. A check that compared literals would
    // never match, and `extend_root_token_duration` would redefine the user on
    // every boot exactly as before — logging out every other replica while
    // reporting that it had avoided doing so.

    #[test]
    fn a_duration_survives_the_round_trip_surrealdb_actually_performs() {
        // Verbatim from `INFO FOR ROOT` against a live datastore seeded by this
        // very code path.
        assert_eq!(
            parse_surql_duration("4w"),
            Some(ROOT_TOKEN_DURATION),
            "`4w` is what SurrealDB returns for the TTL this module writes as \
             `2419200s`; if these stop agreeing the pre-check silently stops working"
        );
        assert_eq!(
            parse_surql_duration(&root_token_duration_surql_literal(ROOT_TOKEN_DURATION)),
            Some(ROOT_TOKEN_DURATION),
        );
    }

    #[test]
    fn compound_and_single_unit_literals_both_parse() {
        assert_eq!(parse_surql_duration("1h"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_surql_duration("90s"), Some(Duration::from_secs(90)));
        assert_eq!(
            parse_surql_duration("1h30m"),
            Some(Duration::from_secs(5400))
        );
        assert_eq!(
            parse_surql_duration("2d12h"),
            Some(Duration::from_secs(2 * 86400 + 12 * 3600))
        );
        // Sub-second units contribute nothing to a TTL in seconds, but must not
        // make the whole literal unparseable.
        assert_eq!(
            parse_surql_duration("1h500ms"),
            Some(Duration::from_secs(3600))
        );
    }

    #[test]
    fn anything_unrecognised_is_none_so_the_caller_redefines() {
        // Every one of these must return None rather than a plausible-looking
        // number. `None` costs a redefine; a wrong number would leave the token
        // duration at SurrealDB's ~1h default while the re-signin task waits
        // weeks — the expiry bug this whole mechanism exists to prevent.
        for literal in ["", "4", "w", "4x", "abc", "-1h", "4 w", "1h30"] {
            assert_eq!(
                parse_surql_duration(literal),
                None,
                "`{literal}` must not parse to a duration"
            );
        }
    }
}

#[cfg(test)]
mod db_config_redaction_tests {
    use super::*;

    /// T-132's follow-up: read-write access to every tenant's data must not
    /// appear in a log line, a panic message or an error chain that renders a
    /// configuration.
    ///
    /// The value comes from `axiam_test_support::test_password` rather than a
    /// literal: a literal datastore password here is indistinguishable, to a
    /// secret scanner, from a real one, and the only honest ways out are a
    /// scanner exemption — `.gitguardian.yaml` is for published RFC test
    /// vectors and nothing else — or not writing one. This is not writing one,
    /// and the assertion is stronger for it, since it holds for whatever value
    /// the helper produces rather than for one string.
    #[test]
    fn the_debug_never_renders_the_datastore_password() {
        let password = axiam_test_support::test_password();
        let config = DbConfig {
            username: "root".into(),
            password: password.clone(),
            ..DbConfig::default()
        };
        let rendered = format!("{config:?}");
        assert!(!rendered.contains(&password));
        assert!(rendered.contains("<redacted>"));
        // The username stays: a connection failure asks "as whom", and that is
        // the field that answers it.
        assert!(rendered.contains("root"));
    }
}
