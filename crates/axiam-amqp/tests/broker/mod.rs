//! What the tests against a real RabbitMQ share: a connection, looks at a
//! queue, accounts with fewer rights, and a proxy that causes outages.

#![allow(dead_code)] // no test binary uses all of it

use std::sync::Arc;
use std::time::Duration;

use axiam_amqp::cache_invalidation::invalidation_queue_name;
use axiam_amqp::{
    AmqpConfig, AmqpManager, AmqpTlsConfig, CacheInvalidationPublisher, InvalidationLiveness,
    keep_cache_invalidation_consumer, keep_cache_invalidation_heartbeat,
};
use axiam_authz::decision_cache::{DecisionCache, DecisionCacheConfig};
use axiam_authz::invalidation::InvalidationEvent;
use axiam_authz::types::{AccessDecision, AccessRequest, SubjectScope};
use lapin::options::{BasicGetOptions, QueueDeclareOptions, QueueDeleteOptions};
use lapin::types::FieldTable;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use uuid::Uuid;

/// Longer than the consumer's first reconnect wait (1 s) and the retry TTL.
pub const PATIENCE: Duration = Duration::from_secs(15);

/// The master signing key of this run.
pub fn master_key() -> Vec<u8> {
    static KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        [Uuid::new_v4(), Uuid::new_v4()]
            .iter()
            .flat_map(|u| u.into_bytes())
            .collect()
    })
    .clone()
}

pub fn test_amqp_config() -> AmqpConfig {
    AmqpConfig {
        url: std::env::var("AXIAM__AMQP__URL")
            .unwrap_or_else(|_| "amqps://axiam:axiam@localhost:5671".to_string()),
        tls: AmqpTlsConfig {
            ca_cert_path: Some(
                std::env::var("AXIAM__AMQP__TLS__CA_CERT_PATH").unwrap_or_else(|_| {
                    concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/../../docker/.secrets/broker-tls/ca.pem"
                    )
                    .to_string()
                }),
            ),
            ..AmqpTlsConfig::default()
        },
        ..AmqpConfig::default()
    }
}

pub async fn connect() -> Arc<AmqpManager> {
    Arc::new(
        AmqpManager::connect_with_retry(&test_amqp_config())
            .await
            .expect("connect to a live RabbitMQ"),
    )
}

pub async fn setup_db() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

pub async fn delete(amqp: &AmqpManager, queue: &str) {
    let channel = amqp.create_channel().await.expect("channel");
    channel
        .queue_delete(queue.into(), QueueDeleteOptions::default())
        .await
        .expect("delete queue");
}

/// Whether the queue is there. A passive declare of a missing queue closes its
/// channel, hence one channel per look.
pub async fn exists(amqp: &AmqpManager, queue: &str) -> bool {
    let channel = amqp.create_channel().await.expect("channel");
    channel
        .queue_declare(
            queue.into(),
            QueueDeclareOptions {
                passive: true,
                ..QueueDeclareOptions::default()
            },
            FieldTable::default(),
        )
        .await
        .is_ok()
}

pub async fn wait_for_queue(amqp: &AmqpManager, queue: &str) {
    let started = std::time::Instant::now();
    while !exists(amqp, queue).await {
        assert!(
            started.elapsed() < PATIENCE,
            "{queue} was not declared again"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The body of the next message on `queue`, if one comes in time.
pub async fn next_on(amqp: &AmqpManager, queue: &str) -> Option<Vec<u8>> {
    let started = std::time::Instant::now();
    while started.elapsed() < PATIENCE {
        if exists(amqp, queue).await {
            let channel = amqp.create_channel().await.expect("channel");
            let got = channel
                .basic_get(queue.into(), BasicGetOptions { no_ack: true })
                .await
                .expect("basic.get");
            if let Some(message) = got {
                return Some(message.delivery.data);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

pub async fn wait_for_consumers(amqp: &AmqpManager, queue: &str) {
    let started = std::time::Instant::now();
    loop {
        let channel = amqp.create_channel().await.expect("channel");
        let declared = channel
            .queue_declare(
                queue.into(),
                QueueDeclareOptions {
                    passive: true,
                    ..QueueDeclareOptions::default()
                },
                FieldTable::default(),
            )
            .await;
        if declared.is_ok_and(|q| q.consumer_count() > 0) {
            return;
        }
        assert!(started.elapsed() < PATIENCE, "no consumer on {queue}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `url` with other credentials, if given, and another port, if given.
fn url_with(url: &str, account: Option<&Account>, port: Option<u16>) -> String {
    let (credentials, host) = url
        .strip_prefix("amqps://")
        .and_then(|rest| rest.rsplit_once('@'))
        .expect("the broker URL names an account");
    let credentials = account.map_or(credentials.to_owned(), |a| {
        format!("{}:{}", a.name, a.password)
    });
    let host = port.map_or(host.to_owned(), |port| format!("localhost:{port}"));
    format!("amqps://{credentials}@{host}")
}

pub async fn connect_as(account: Option<&Account>, port: Option<u16>) -> Arc<AmqpManager> {
    connect_with(account, port, "").await
}

/// [`connect_as`], with parameters of the AMQP URL (`?heartbeat=4`).
pub async fn connect_with(
    account: Option<&Account>,
    port: Option<u16>,
    parameters: &str,
) -> Arc<AmqpManager> {
    let mut config = test_amqp_config();
    config.url = url_with(&config.url, account, port) + parameters;
    Arc::new(
        AmqpManager::connect_with_retry(&config)
            .await
            .expect("connect to a live RabbitMQ"),
    )
}

/// The broker's management API, with the account of the AMQP URL.
struct Management {
    http: reqwest::Client,
    base: String,
    user: String,
    password: String,
}

impl Management {
    fn new() -> Self {
        let url = test_amqp_config().url;
        let (user, password) = url
            .strip_prefix("amqps://")
            .and_then(|rest| rest.rsplit_once('@'))
            .and_then(|(credentials, _)| credentials.split_once(':'))
            .expect("the broker URL names an account");
        Self {
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            base: std::env::var("AXIAM_TEST_RABBITMQ_MANAGEMENT_URL")
                .unwrap_or_else(|_| "http://localhost:15672".to_owned()),
            user: user.to_owned(),
            password: password.to_owned(),
        }
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> reqwest::Response {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .basic_auth(&self.user, Some(&self.password));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("the management API answers");
        assert!(
            response.status().is_success(),
            "the management API answers {}",
            response.status()
        );
        response
    }
}

/// A broker account of one test.
pub struct Account {
    pub name: String,
    password: String,
}

impl Account {
    /// The arguments are the broker's patterns for resource names.
    pub async fn create(configure: &str, write: &str, read: &str) -> Self {
        let account = Self {
            name: format!("test-{}", Uuid::new_v4()),
            password: Uuid::new_v4().to_string(),
        };
        let api = Management::new();
        api.send(
            reqwest::Method::PUT,
            &format!("/api/users/{}", account.name),
            Some(serde_json::json!({"password": account.password, "tags": ""})),
        )
        .await;
        account.grant(configure, write, read).await;
        account
    }

    /// Replaces the account's rights.
    pub async fn grant(&self, configure: &str, write: &str, read: &str) {
        Management::new()
            .send(
                reqwest::Method::PUT,
                &format!("/api/permissions/%2F/{}", self.name),
                Some(serde_json::json!({"configure": configure, "write": write, "read": read})),
            )
            .await;
    }

    /// The channels the account has open. The broker counts them every five
    /// seconds.
    pub async fn channels(&self) -> usize {
        let all: serde_json::Value = Management::new()
            .send(reqwest::Method::GET, "/api/channels", None)
            .await
            .json()
            .await
            .expect("a list of channels");
        all.as_array()
            .expect("a list of channels")
            .iter()
            .filter(|c| c["user"] == self.name.as_str())
            .count()
    }

    pub async fn remove(self) {
        Management::new()
            .send(
                reqwest::Method::DELETE,
                &format!("/api/users/{}", self.name),
                None,
            )
            .await;
    }
}

/// A TCP proxy in front of the broker, to cut the connection at a chosen
/// moment, to keep the broker's answers back, and to go silent.
pub struct Outage {
    pub port: u16,
    down: watch::Sender<bool>,
    held: watch::Sender<bool>,
    silent: watch::Sender<bool>,
}

impl Outage {
    pub async fn proxy() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let (down, is_down) = watch::channel(false);
        let (held, is_held) = watch::channel(false);
        let (silent, is_silent) = watch::channel(false);
        let broker = test_amqp_config().url;
        let broker = broker.rsplit_once('@').expect("credentials").1;
        let broker = broker.split('/').next().expect("host").to_owned();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                if *is_down.borrow() {
                    continue; // dropped: the connection is refused
                }
                let server = TcpStream::connect(&broker).await.expect("the broker");
                let (is_down, is_held) = (is_down.clone(), is_held.clone());
                let is_silent = is_silent.clone();
                tokio::spawn(relay(client, server, is_down, is_held, is_silent));
            }
        });
        Self {
            port,
            down,
            held,
            silent,
        }
    }

    /// Cut the connection, and refuse new ones until [`Self::up`].
    pub fn down(&self) {
        self.down.send_replace(true);
    }

    pub fn up(&self) {
        self.down.send_replace(false);
    }

    /// Pass nothing on in either direction, or go on where it stopped. Nobody is
    /// told: no connection is reset or refused, as if the packets were dropped.
    pub fn silence(&self, silent: bool) {
        self.silent.send_replace(silent);
    }

    /// Keep back what the broker sends, or let it through again.
    pub fn hold_answers(&self, hold: bool) {
        self.held.send_replace(hold);
    }

    pub fn holds_answers(&self) -> bool {
        *self.held.borrow()
    }
}

async fn relay(
    client: TcpStream,
    server: TcpStream,
    mut is_down: watch::Receiver<bool>,
    mut is_held: watch::Receiver<bool>,
    mut is_silent: watch::Receiver<bool>,
) {
    let (mut from_client, mut to_client) = client.into_split();
    let (mut from_server, mut to_server) = server.into_split();
    let mut no_requests = is_silent.clone();
    let requests = async {
        let mut buffer = [0u8; 16 * 1024];
        while let Ok(n @ 1..) = from_client.read(&mut buffer).await {
            let _ = no_requests.wait_for(|silent| !silent).await;
            if to_server.write_all(&buffer[..n]).await.is_err() {
                break;
            }
        }
        // Nor does either side learn that the other has closed.
        let _ = no_requests.wait_for(|silent| !silent).await;
    };
    let answers = async {
        let mut buffer = [0u8; 16 * 1024];
        while let Ok(n @ 1..) = from_server.read(&mut buffer).await {
            let _ = is_held.wait_for(|held| !held).await;
            let _ = is_silent.wait_for(|silent| !silent).await;
            if to_client.write_all(&buffer[..n]).await.is_err() {
                break;
            }
        }
        let _ = is_silent.wait_for(|silent| !silent).await;
    };
    tokio::select! {
        biased; // nothing gets through once the connection is cut
        _ = is_down.wait_for(|down| *down) => {}
        () = requests => {}
        () = answers => {}
    }
}

/// How many messages wait in `queue`.
pub async fn messages(amqp: &AmqpManager, queue: &str) -> u32 {
    let channel = amqp.create_channel().await.expect("channel");
    channel
        .queue_declare(
            queue.into(),
            QueueDeclareOptions {
                passive: true,
                ..QueueDeclareOptions::default()
            },
            FieldTable::default(),
        )
        .await
        .expect("the queue exists")
        .message_count()
}

/// Look until `done` says so.
pub async fn eventually(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let started = std::time::Instant::now();
    while !done().await {
        assert!(started.elapsed() < PATIENCE, "not in time: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// One replica's decision cache with what the server runs for it: the consumer
/// of the invalidations and the heartbeat, here every second.
pub struct Replica {
    pub cache: Arc<DecisionCache>,
    id: Uuid,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Replica {
    pub fn start(amqp: &Arc<AmqpManager>) -> Self {
        let id = Uuid::new_v4();
        let cache = Arc::new(DecisionCache::new(DecisionCacheConfig {
            ttl: Duration::from_secs(3600), // only an invalidation empties it
            ..DecisionCacheConfig::default()
        }));
        cache.set_trusted(false);
        let liveness = Arc::new(InvalidationLiveness::new());
        let consumer = keep_cache_invalidation_consumer(
            amqp.clone(),
            Arc::clone(&cache),
            master_key(),
            id,
            chrono::Duration::seconds(300),
            Some(Arc::clone(&liveness)),
        );
        let heartbeat = keep_cache_invalidation_heartbeat(
            Arc::new(CacheInvalidationPublisher::new(
                amqp.clone(),
                master_key(),
                id,
            )),
            Arc::clone(&cache),
            liveness,
            Duration::from_secs(1),
        );
        Self {
            cache,
            id,
            tasks: vec![tokio::spawn(consumer), tokio::spawn(heartbeat)],
        }
    }

    pub async fn trusted(&self, within: Duration) {
        let started = std::time::Instant::now();
        while !self.cache.is_trusted() {
            assert!(started.elapsed() < within, "the cache is not trusted again");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Cache an allow of a new tenant.
    pub fn cache_an_allow(&self) -> AccessRequest {
        let request = AccessRequest {
            tenant_id: Uuid::new_v4(),
            subject_scope: SubjectScope::Tenant,
            subject_id: Uuid::new_v4(),
            action: "read".into(),
            resource_id: Uuid::new_v4(),
            scope: None,
        };
        self.cache.insert(&request, AccessDecision::Allow);
        assert!(self.has(&request), "the cache takes entries");
        request
    }

    pub fn has(&self, request: &AccessRequest) -> bool {
        self.cache.get(request).is_some()
    }

    /// The invalidations of another replica arrive, every one: a second
    /// consumer on the queue would take its share of them.
    pub async fn hears_the_others(&self, others: &Arc<AmqpManager>) {
        let publisher =
            CacheInvalidationPublisher::new(others.clone(), master_key(), Uuid::new_v4());
        for _ in 0..6 {
            let request = self.cache_an_allow();
            publisher
                .publish_event(InvalidationEvent::Tenant {
                    tenant_id: request.tenant_id,
                })
                .await
                .expect("confirmed");
            eventually("the invalidation is applied", async || !self.has(&request)).await;
        }
        assert!(self.cache.is_trusted(), "an invalidation costs no trust");
        // The broker counts them every few seconds.
        let queue = invalidation_queue_name(self.id);
        eventually("one consumer is left", async || {
            consumers_of(&queue).await == 1
        })
        .await;
    }
}

impl Drop for Replica {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// How many consumers the broker counts on `queue`, an exclusive one included.
async fn consumers_of(queue: &str) -> usize {
    let all: serde_json::Value = Management::new()
        .send(reqwest::Method::GET, "/api/consumers", None)
        .await
        .json()
        .await
        .expect("a list of consumers");
    all.as_array()
        .expect("a list of consumers")
        .iter()
        .filter(|c| c["queue"]["name"] == queue)
        .count()
}
