//! Boot-path coverage for `start_grpc_server` and the gRPC rate-limit layer
//! constructors — driven without the `client` feature so it runs in the
//! default coverage pass.
//!
//! `start_grpc_server` serves forever, so each boot test races it against a
//! short timeout: all of the synchronous setup (rate-limit layers, service
//! registration, transport limits, TLS branch selection) executes before the
//! server parks on its accept loop, which is exactly the code we want to cover.
//!
//! # What moved out of here in R-1
//!
//! The two "a set-but-unreadable path must panic at boot" tests used to live
//! here, because `start_grpc_server` read `AXIAM__GRPC_TLS_CERT_PATH` /
//! `_KEY_PATH` itself. It no longer does — the composition root reads them and
//! passes a [`GrpcTls`] value, because building a config that shares the REST
//! listener's certificate resolver is only possible in the crate that owns the
//! resolver. Those tests moved with the behaviour, to
//! `axiam-server`'s `tls` module, along with new coverage for the resolver
//! being genuinely shared. Nothing about the guarantee changed: a typo is
//! still a failed boot.
//!
//! What is tested here instead is that both listener modes come up. The TLS
//! mode's *behaviour* — a renewal mid-flight, a TLS 1.2 client refused, the
//! peer address reaching the rate limiter, a handshake flood — is covered by
//! the unit tests in `src/tls_incoming.rs`, which can drive the accept loop
//! directly.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axiam_api_grpc::GrpcConfig;
use axiam_api_grpc::middleware::rate_limit::{GrpcSharedRateLimitLayer, build_grpc_governor_layer};
use axiam_api_grpc::{GrpcTls, start_grpc_server};
use axiam_auth::config::AuthConfig;
use axiam_authz::AuthorizationEngine;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealGroupRepository, SurrealOrganizationRepository,
    SurrealPermissionRepository, SurrealReactorRepository, SurrealResourceRepository,
    SurrealRoleRepository, SurrealScopeRepository, SurrealTenantRepository, SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use tokio_stream::StreamExt;

type TestDb = surrealdb::engine::local::Db;
type TestEngine = AuthorizationEngine<
    SurrealRoleRepository<TestDb>,
    SurrealPermissionRepository<TestDb>,
    SurrealResourceRepository<TestDb>,
    SurrealScopeRepository<TestDb>,
    SurrealGroupRepository<TestDb>,
>;

const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----";
const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----";

/// A TLS 1.3-only server configuration over a throwaway self-signed leaf
/// (CN=localhost), generated at test runtime rather than written as a PEM
/// literal (which static secret scanners flag). Not a real credential.
///
/// Shaped like what `axiam_server::tls::build_grpc_rustls_server_config`
/// hands the listener in production — that function cannot be called from
/// here, since `axiam-server` is layer 8 and this crate is layer 6.
fn test_tls_config() -> Arc<rustls::ServerConfig> {
    test_tls_material().0
}

/// [`test_tls_config`] and the leaf it serves, for a client that must trust it.
fn test_tls_material() -> (
    Arc<rustls::ServerConfig>,
    rustls::pki_types::CertificateDer<'static>,
) {
    // Both `ring` and `aws-lc-rs` are linked transitively, so nothing may
    // resolve the process-default provider implicitly. The production builder
    // passes AXIAM's provider explicitly; so does this one.
    let provider = Arc::new(axiam_core::tls::crypto_provider());
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate self-signed test cert");
    let cert = rustls::pki_types::CertificateDer::from(generated.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::try_from(generated.signing_key.serialize_der())
        .expect("serialize the test key to DER");

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be configurable")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("the generated pair must build a server config");
    config.alpn_protocols = vec![b"h2".to_vec()];
    (Arc::new(config), cert)
}

use axiam_test_support::test_password;

fn test_auth_config() -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: PRIV_PEM.into(),
        jwt_public_key_pem: PUB_PEM.into(),
        jwt_issuer: "axiam-test".into(),
        ..Default::default()
    }
}

async fn setup() -> (Surreal<TestDb>, SurrealUserRepository<TestDb>) {
    let (db, user_repo, _tenant) = setup_with_tenant().await;
    (db, user_repo)
}

/// [`setup`], also returning the seeded tenant: a test that presents a token
/// must name a tenant that exists, since the admission layer refuses the
/// credentials of one that does not (SB-03, C3).
async fn setup_with_tenant() -> (
    Surreal<TestDb>,
    SurrealUserRepository<TestDb>,
    axiam_core::models::tenant::Tenant,
) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Boot Org".into(),
            slug: "boot-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Boot Tenant".into(),
            slug: "boot-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let user_repo = SurrealUserRepository::new(db.clone());
    user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "boot-user".into(),
            email: "boot-user@example.com".into(),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap();

    (db.clone(), user_repo, tenant)
}

fn make_engine(db: &Surreal<TestDb>) -> TestEngine {
    AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    )
}

/// X1 / R2.3 — the extra reactor-admin arguments every `start_grpc_server`
/// call site below now needs: its own `AuthorizationEngine` instance (the
/// type does not implement `Clone`, so `make_engine` is called again rather
/// than reused), a reactor repository, an audit repository, and a routing
/// invalidator. These boot tests never register a reactor, so a no-op
/// invalidator is correct — nothing here exercises `ReactorAdminService`
/// itself; that lives in the CRUD-level test coverage for the service.
#[allow(clippy::type_complexity)]
fn reactor_admin_args(
    db: &Surreal<TestDb>,
) -> (
    TestEngine,
    SurrealReactorRepository<TestDb>,
    SurrealAuditLogRepository<TestDb>,
    std::sync::Arc<dyn Fn(uuid::Uuid) + Send + Sync>,
) {
    (
        make_engine(db),
        SurrealReactorRepository::new(db.clone()),
        SurrealAuditLogRepository::new(db.clone()),
        std::sync::Arc::new(|_tenant_id| {}),
    )
}

/// Everything `start_grpc_server` needs that these boot tests do not vary,
/// so the two mode tests below differ in exactly one argument — the [`GrpcTls`]
/// value — and a reader can see that that is the only difference.
#[allow(clippy::type_complexity)]
async fn boot(
    tls: GrpcTls,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    boot_at("127.0.0.1:0".parse().unwrap(), tls, shutdown).await
}

/// [`boot`] on a chosen address, for the tests that connect to the listener.
#[allow(clippy::type_complexity)]
async fn boot_at(
    addr: SocketAddr,
    tls: GrpcTls,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (db, user_repo) = setup().await;
    boot_with(db, user_repo, addr, tls, shutdown).await
}

/// [`boot_at`] over a database the caller has already seeded.
async fn boot_with(
    db: Surreal<TestDb>,
    user_repo: SurrealUserRepository<TestDb>,
    addr: SocketAddr,
    tls: GrpcTls,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let engine = make_engine(&db);
    let (reactor_engine, reactor_repo, reactor_audit_repo, reactor_routing_invalidator) =
        reactor_admin_args(&db);
    let grpc_config = GrpcConfig {
        host: "127.0.0.1".into(),
        port: 0,
        grpc_authz_per_sec: 100,
        ..GrpcConfig::default()
    };

    start_grpc_server(
        addr,
        engine,
        user_repo,
        test_auth_config(),
        &grpc_config,
        db.clone(),
        16,
        // A4/J10: strict revocation off — the shipped default posture.
        None,
        reactor_engine,
        reactor_repo,
        reactor_audit_repo,
        reactor_routing_invalidator,
        // SEC-101: the test double's transport can dispatch.
        true,
        // B1: in production this is a clone of `AppState`'s process-wide gate;
        // these tests only need the boot path to accept one.
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
        // In production this resolves the tenant's configured
        // `max_failed_login_attempts` from the settings store; the boot path
        // only needs to accept a source.
        std::sync::Arc::new(axiam_auth::lockout::StaticLockoutPolicy(
            axiam_auth::lockout::policy_from_config(&test_auth_config()),
        )),
        // SA-12: `UserService`'s own engine (the type is not `Clone`).
        make_engine(&db),
        // H-026.
        std::sync::Arc::new(axiam_auth::machine::MachinePrincipals::new(
            axiam_db::repository::SurrealServiceAccountRepository::new(db.clone()),
            axiam_db::repository::SurrealOAuth2ClientRepository::new(db.clone()),
        )),
        tls,
        axiam_core::models::deployment::DeploymentProfile::Full,
        shutdown,
    )
    .await
}

/// Plan §2 test 5 — plaintext mode is unchanged by R-1.
///
/// This arm binds and accepts on its own (`plain_incoming`) and hands tonic
/// plain TCP streams with `TCP_NODELAY` set; no handshake runs. The E2E suite
/// and every benchmark that is not the native-TLS overlay depend on it, so it
/// is asserted rather than assumed.
#[tokio::test]
async fn start_grpc_server_boots_in_plaintext_mode() {
    // The server serves indefinitely; time out once all setup has run and it
    // has parked on its accept loop. A timeout (not a completion) is the
    // success signal that boot reached the serving state without erroring.
    let result = tokio::time::timeout(
        Duration::from_millis(400),
        boot(GrpcTls::Plaintext, std::future::pending()),
    )
    .await;
    assert!(
        result.is_err(),
        "server unexpectedly returned before timeout: {result:?}"
    );
}

/// TLS-enabled boot path (REQ-15 AC-1 / R-1): given a `GrpcTls::Rustls`
/// configuration, the listener must bind, stand up its own accept loop, and
/// park exactly like the plaintext path — same race-against-timeout technique.
///
/// Where the pre-R-1 version of this test set two environment variables, this
/// one passes a value: reading the environment is the composition root's job
/// now, and `axiam-server`'s tests cover it.
#[tokio::test]
async fn start_grpc_server_boots_in_tls_mode() {
    let result = tokio::time::timeout(
        Duration::from_millis(400),
        boot(
            GrpcTls::Rustls(test_tls_config(), None),
            std::future::pending(),
        ),
    )
    .await;
    assert!(
        result.is_err(),
        "TLS-mode server unexpectedly returned before timeout: {result:?}"
    );
}

/// P23W5-A11 — the listener has an orderly stop. Once the shutdown future the
/// composition root passes resolves, the server returns `Ok(())` instead of
/// serving until the process ends, in plaintext and in TLS mode (the two arms
/// reach tonic through different entry points).
#[tokio::test]
async fn start_grpc_server_stops_in_order_when_its_shutdown_future_resolves() {
    for tls in [GrpcTls::Plaintext, GrpcTls::Rustls(test_tls_config(), None)] {
        let mode = matches!(tls, GrpcTls::Rustls(..));
        let stop = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
        };
        let result = tokio::time::timeout(Duration::from_secs(10), boot(tls, stop))
            .await
            .unwrap_or_else(|_| panic!("the server (tls: {mode}) ignored its shutdown future"));
        assert!(
            result.is_ok(),
            "an orderly stop is not an error: {result:?}"
        );
    }
}

/// A `GrpcTls` value is cloneable, because the composition root builds one and
/// the listener task takes it by value.
///
/// Trivial, and worth one line: `Arc<ServerConfig>` is what makes it cheap, and
/// someone replacing it with an owned `ServerConfig` would make every clone a
/// full copy of the certificate resolver's handle graph — and, worse, would
/// stop the two listeners sharing one resolver.
#[test]
fn grpc_tls_is_cheaply_cloneable() {
    let tls = GrpcTls::Rustls(test_tls_config(), None);
    let clone = tls.clone();
    match (tls, clone) {
        (GrpcTls::Rustls(a, _), GrpcTls::Rustls(b, _)) => {
            assert!(Arc::ptr_eq(&a, &b), "cloning must share the configuration");
        }
        _ => panic!("clone must preserve the variant"),
    }
}

#[test]
fn build_grpc_governor_layer_constructs_with_valid_rate() {
    // Exercises the quota/burst math and key-extractor wiring.
    let _layer = build_grpc_governor_layer(50);
}

#[test]
#[should_panic(expected = "grpc_authz_per_sec must be >= 1")]
fn build_grpc_governor_layer_panics_on_zero_rate() {
    let _ = build_grpc_governor_layer(0);
}

#[tokio::test]
async fn shared_rate_limit_layer_is_cloneable() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    let layer = GrpcSharedRateLimitLayer::new(db, "grpc_authz", 100, 0);
    // Cloning is what tonic/tower does per connection — cover the Clone impl.
    let _clone = layer.clone();
}

/// SA-44: the inbound message cap is stated, not inherited from tonic. A pin
/// of the constant only. The test below checks that the running server refuses
/// a message over 4 MiB, but it does not prove the `max_decoding_message_size`
/// calls are what enforce it: it would also pass without them while tonic's own
/// default is 4 MiB.
#[test]
fn inbound_message_cap_is_four_mib() {
    assert_eq!(
        axiam_api_grpc::server::MAX_DECODING_MESSAGE_BYTES,
        4 * 1024 * 1024
    );
}

/// QR1-8: the cap is applied by the running server, not only declared. A
/// message just over 4 MiB sent to a service is refused with
/// `ResourceExhausted`/`OutOfRange` before the service sees it, and one just
/// under the cap is accepted by the same service. (Were the
/// `max_decoding_message_size` calls removed from `server.rs`, this would still
/// hold for as long as tonic's default is 4 MiB; it is the test that notices
/// that default changing, which the constant pin cannot.)
#[tokio::test]
async fn the_running_server_refuses_a_message_over_the_cap() {
    use axiam_api_grpc::proto::{IntrospectTokenRequest, IntrospectTokenResponse};

    // The literal, not the constant: the test states the cap the server must
    // enforce, so changing the constant (or tonic's default) fails it.
    let cap: usize = 4 * 1024 * 1024;
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    // The token below names this seeded tenant: a token for a tenant that does
    // not exist is refused at admission (SB-03), before the cap is reached.
    let (db, user_repo, tenant) = setup_with_tenant().await;
    let server = tokio::spawn(boot_with(
        db,
        user_repo,
        addr,
        GrpcTls::Plaintext,
        std::future::pending(),
    ));

    let channel = {
        let mut connected = None;
        for _ in 0..100 {
            if let Ok(channel) = tonic::transport::Channel::from_shared(format!("http://{addr}"))
                .unwrap()
                .connect()
                .await
            {
                connected = Some(channel);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        connected.expect("the gRPC server must come up")
    };

    let token = axiam_auth::token::issue_access_token(
        uuid::Uuid::new_v4(),
        tenant.id,
        tenant.organization_id,
        &["profile".to_string()],
        &test_auth_config(),
        uuid::Uuid::new_v4().to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap();

    let call = |padding: usize| {
        let channel = channel.clone();
        let token = token.clone();
        async move {
            let mut request = tonic::Request::new(IntrospectTokenRequest {
                access_token: "a".repeat(padding),
            });
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            let mut grpc = tonic::client::Grpc::new(channel);
            grpc.ready().await.unwrap();
            grpc.unary::<_, IntrospectTokenResponse, _>(
                request,
                "/axiam.v1.TokenService/IntrospectToken".parse().unwrap(),
                tonic_prost::ProstCodec::default(),
            )
            .await
        }
    };

    // Positive control: a message under the cap reaches the service (which
    // answers `active: false` for a string that is not a token).
    let under = call(cap - 4096)
        .await
        .expect("a message under the cap must be accepted");
    assert!(!under.into_inner().active);

    let over = call(cap + 4096)
        .await
        .expect_err("a message over the cap must be refused");
    assert!(
        matches!(
            over.code(),
            tonic::Code::ResourceExhausted | tonic::Code::OutOfRange
        ),
        "an oversized message must be refused by the size limit, got {over:?}"
    );

    server.abort();
}

/// Boots the server in plaintext mode over a fresh database and connects.
async fn boot_and_connect() -> (tokio::task::JoinHandle<()>, tonic::transport::Channel) {
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let server = tokio::spawn(async move {
        boot_at(addr, GrpcTls::Plaintext, std::future::pending())
            .await
            .unwrap();
    });
    for _ in 0..100 {
        if let Ok(channel) = tonic::transport::Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
        {
            return (server, channel);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the gRPC server must come up");
}

/// In the rate limiter's identity family, 500 calls a second here.
const INTROSPECT: &str = "/axiam.v1.TokenService/IntrospectToken";
/// In the rate limiter's admin family, 10 calls a second here.
const GET_USER: &str = "/axiam.v1.UserService/GetUser";

/// Calls `method` without a bearer token, so that the server refuses it before
/// it reads the message (whose type therefore does not matter).
async fn call_without_token(
    channel: &tonic::transport::Channel,
    method: &'static str,
    message_bytes: usize,
) -> tonic::Status {
    use axiam_api_grpc::proto::{IntrospectTokenRequest, IntrospectTokenResponse};

    let mut grpc = tonic::client::Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    grpc.unary::<_, IntrospectTokenResponse, _>(
        tonic::Request::new(IntrospectTokenRequest {
            access_token: "a".repeat(message_bytes),
        }),
        method.parse().unwrap(),
        tonic_prost::ProstCodec::default(),
    )
    .await
    .expect_err("a call without a token must be refused")
}

/// Sends a request body of [`FLOOD_BYTES`] on one call without a token; returns
/// the answer and how much of the body the connection took.
async fn flood_without_token(
    channel: &tonic::transport::Channel,
    method: &'static str,
) -> (Result<(), tonic::Status>, usize) {
    use axiam_api_grpc::proto::{IntrospectTokenRequest, IntrospectTokenResponse};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MESSAGE: usize = 16 * 1024;
    let sent = Arc::new(AtomicUsize::new(0));
    let counter = sent.clone();
    let messages = tokio_stream::iter(0..FLOOD_BYTES / MESSAGE).map(move |_| {
        counter.fetch_add(MESSAGE, Ordering::SeqCst);
        IntrospectTokenRequest {
            access_token: "a".repeat(MESSAGE),
        }
    });
    // The flood is followed by silence, never by an end of the body.
    let messages = messages.chain(tokio_stream::pending());

    let mut grpc = tonic::client::Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        grpc.client_streaming::<_, _, IntrospectTokenResponse, _>(
            tonic::Request::new(messages),
            method.parse().unwrap(),
            tonic_prost::ProstCodec::default(),
        ),
    )
    .await
    .unwrap_or_else(|_| {
        panic!(
            "a refused call must be answered while its body is still open ({} bytes taken)",
            sent.load(Ordering::SeqCst)
        )
    });
    (answer.map(|_| ()), sent.load(Ordering::SeqCst))
}

const FLOOD_BYTES: usize = 64 * 1024 * 1024;

/// What one refused call may take from the client: the drain's 64 KiB, the
/// 1 MiB HTTP/2 window that is open before the server reads anything, and the
/// client's own send buffers.
const MAX_ACCEPTED_BYTES: usize = 4 * 1024 * 1024;

/// A-01: an endless body on a call without a token is refused promptly, and
/// the server does not take it in.
#[tokio::test]
async fn an_endless_body_without_a_token_is_not_taken_in() {
    let (server, channel) = boot_and_connect().await;
    let (answer, sent) = flood_without_token(&channel, INTROSPECT).await;
    assert_eq!(answer.unwrap_err().code(), tonic::Code::Unauthenticated);
    assert!(
        sent <= MAX_ACCEPTED_BYTES,
        "the server took {sent} bytes of a refused call"
    );
    server.abort();
}

/// A-01: the same for a call the rate limiter refuses.
#[tokio::test]
async fn an_endless_body_over_the_rate_limit_is_not_taken_in() {
    let (server, channel) = boot_and_connect().await;
    // The limiter refills all the time, so repeat until a flood meets the
    // empty bucket.
    for _ in 0..20 {
        let calls = (0..50).map(|_| call_without_token(&channel, GET_USER, 0));
        futures::future::join_all(calls).await;
        let (answer, sent) = flood_without_token(&channel, GET_USER).await;
        assert!(
            sent <= MAX_ACCEPTED_BYTES,
            "the server took {sent} bytes of a refused call"
        );
        if answer.unwrap_err().code() == tonic::Code::ResourceExhausted {
            server.abort();
            return;
        }
    }
    panic!("no flood met the rate limiter");
}

/// An honest client whose large message is refused reads the reason, although
/// the server stops reading before the message ends.
#[tokio::test]
async fn a_refused_call_with_a_large_message_gets_its_status() {
    let (server, channel) = boot_and_connect().await;
    for _ in 0..20 {
        let status = call_without_token(&channel, INTROSPECT, 4 * 1024 * 1024 - 4096).await;
        assert_eq!(status.code(), tonic::Code::Unauthenticated, "{status:?}");
    }
    server.abort();
}

/// Refused calls must not cost the client its connection. A `GOAWAY` would
/// show as `Unavailable`, after about 100 of them.
#[tokio::test]
async fn many_refused_calls_do_not_end_the_connection() {
    let (server, channel) = boot_and_connect().await;
    for _ in 0..600 {
        let status = call_without_token(&channel, INTROSPECT, 0).await;
        assert!(
            matches!(
                status.code(),
                tonic::Code::Unauthenticated | tonic::Code::ResourceExhausted
            ),
            "{status:?}"
        );
    }
    server.abort();
}

/// PQ-KEX — over a real socket, through `tls_incoming` and tonic: a client
/// offering ONLY one of the three hybrid groups completes the gRPC listener's
/// handshake and is served HTTP/2, and so does a client offering only X25519,
/// P-256 or P-384. The group is read back from the client's connection, which is what the server agreed to.
#[tokio::test]
async fn the_running_tls_listener_negotiates_every_offered_group() {
    use rustls::NamedGroup;
    use rustls::crypto::aws_lc_rs::kx_group;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (config, cert) = test_tls_material();
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let server = tokio::spawn(boot_at(
        addr,
        GrpcTls::Rustls(config, None),
        std::future::pending(),
    ));

    for (group, expected) in [
        (kx_group::X25519MLKEM768, NamedGroup::X25519MLKEM768),
        (kx_group::SECP256R1MLKEM768, NamedGroup::secp256r1MLKEM768),
        (kx_group::SECP384R1MLKEM1024, NamedGroup::secp384r1MLKEM1024),
        (kx_group::X25519, NamedGroup::X25519),
        (kx_group::SECP256R1, NamedGroup::secp256r1),
        (kx_group::SECP384R1, NamedGroup::secp384r1),
    ] {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: vec![group],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));

        let mut tls = None;
        for _ in 0..100 {
            if let Ok(tcp) = tokio::net::TcpStream::connect(addr).await {
                let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
                tls = Some(connector.connect(name, tcp).await.expect("TLS handshake"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut tls = tls.expect("the gRPC TLS listener must come up");

        let (_, session) = tls.get_ref();
        assert_eq!(
            session
                .negotiated_key_exchange_group()
                .expect("a group was negotiated")
                .name(),
            expected
        );
        assert_eq!(session.alpn_protocol(), Some(&b"h2"[..]));

        // The connection is served: tonic answers the HTTP/2 preface with a
        // SETTINGS frame (type 0x4).
        tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        let mut frame = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut frame))
            .await
            .expect("the server answers")
            .expect("a frame header");
        assert_eq!(frame[3], 0x4, "the first server frame is SETTINGS");
    }
    server.abort();
}

/// Completes a TLS handshake with the listener over `socket`.
async fn handshake(
    socket: tokio::net::TcpStream,
    cert: &rustls::pki_types::CertificateDer<'static>,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let provider = Arc::new(axiam_core::tls::crypto_provider());
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec()];
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio_rustls::TlsConnector::from(Arc::new(client)).connect(name, socket),
    )
    .await
    .map_err(|_| std::io::Error::other("no handshake within 5 s"))?
}

/// Takes every file descriptor this process may still open.
fn take_all_descriptors() -> Vec<std::fs::File> {
    std::iter::from_fn(|| std::fs::File::open("/dev/null").ok()).collect()
}

/// The CPU time this process has used.
fn cpu_time() -> Duration {
    // SAFETY: `rusage` is plain data and the pointer is valid for the call.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    [usage.ru_utime, usage.ru_stime]
        .iter()
        .map(|t| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1_000))
        .sum()
}

/// A-02: a TLS listener that finds no descriptor for a connection waits, without
/// spinning, and serves that connection and new ones once descriptors are free.
/// It used to end the gRPC server. A stop during the wait is still prompt.
///
/// The limit is the whole process's, so the body runs in a child process.
#[test]
fn a_tls_listener_out_of_descriptors_serves_again_once_some_are_free() {
    const NAME: &str = "a_tls_listener_out_of_descriptors_serves_again_once_some_are_free";
    const CHILD: &str = "AXIAM_TEST_DESCRIPTOR_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(exhaust_and_recover());
}

async fn exhaust_and_recover() {
    use tokio::net::{TcpSocket, TcpStream};

    let (config, cert) = test_tls_material();
    let addr = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(boot_at(addr, GrpcTls::Rustls(config, None), async move {
        let _ = stopped.await;
    }));
    let mut first = None;
    for _ in 0..200 {
        if let Ok(tcp) = TcpStream::connect(addr).await {
            first = Some(tcp);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let first = first.expect("the gRPC TLS listener must come up");
    drop(handshake(first, &cert).await.expect("served before"));

    // SAFETY: `rlimit` is plain data and the pointers are valid for the calls.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = 128;
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
    }

    // The clients' sockets exist before the descriptors run out.
    let waiting = TcpSocket::new_v4().unwrap();
    let held = take_all_descriptors();
    let waiting = waiting.connect(addr).await.expect("the backlog takes it");
    let cpu = cpu_time();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let cpu = cpu_time() - cpu;
    if server.is_finished() {
        panic!("the gRPC server ended: {:?}", server.await);
    }
    assert!(cpu < Duration::from_millis(500), "it spins: {cpu:?} in 1 s");

    drop(held);
    let waited = handshake(waiting, &cert)
        .await
        .expect("the one that waited");
    let new = TcpStream::connect(addr).await.unwrap();
    let new = handshake(new, &cert).await.expect("a new one");
    drop((waited, new));

    let waiting = TcpSocket::new_v4().unwrap();
    let held = take_all_descriptors();
    let waiting = waiting.connect(addr).await.expect("the backlog takes it");
    tokio::time::sleep(Duration::from_millis(100)).await;
    stop.send(()).unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .expect("a stop while the listener waits is prompt")
        .unwrap();
    assert!(outcome.is_ok(), "an orderly stop: {outcome:?}");
    drop((held, waiting));

    // The accept loop ends with the server and closes the port.
    let mut closed = false;
    for _ in 0..50 {
        closed = TcpStream::connect(addr).await.is_err();
        if closed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(closed, "the port is still open after the stop");
}

/// Sends the HTTP/2 preface and reads the server's SETTINGS frame.
async fn plaintext_served(mut tcp: tokio::net::TcpStream) -> tokio::net::TcpStream {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    tcp.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    let mut frame = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut frame))
        .await
        .expect("the server answers")
        .expect("a frame header");
    assert_eq!(frame[3], 0x4, "the first server frame is SETTINGS");
    tcp
}

/// The plaintext listener waits out a lack of descriptors as the TLS one does.
/// tonic's own incoming asked `accept()` again at once and spun a core.
#[test]
fn a_plaintext_listener_out_of_descriptors_waits_without_spinning() {
    const NAME: &str = "a_plaintext_listener_out_of_descriptors_waits_without_spinning";
    const CHILD: &str = "AXIAM_TEST_PLAINTEXT_DESCRIPTOR_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(exhaust_plaintext_and_recover());
}

async fn exhaust_plaintext_and_recover() {
    use tokio::net::{TcpSocket, TcpStream};

    let addr = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(boot_at(addr, GrpcTls::Plaintext, async move {
        let _ = stopped.await;
    }));
    let mut first = None;
    for _ in 0..200 {
        if let Ok(tcp) = TcpStream::connect(addr).await {
            first = Some(tcp);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(plaintext_served(first.expect("the gRPC listener must come up")).await);

    // SAFETY: `rlimit` is plain data and the pointers are valid for the calls.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = 128;
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
    }

    // The client's socket exists before the descriptors run out.
    let waiting = TcpSocket::new_v4().unwrap();
    let held = take_all_descriptors();
    let waiting = waiting.connect(addr).await.expect("the backlog takes it");
    let cpu = cpu_time();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let cpu = cpu_time() - cpu;
    assert!(!server.is_finished(), "the gRPC server ended");
    assert!(cpu < Duration::from_millis(500), "it spins: {cpu:?} in 1 s");

    drop(held);
    let waited = plaintext_served(waiting).await;
    let new = plaintext_served(TcpStream::connect(addr).await.unwrap()).await;
    drop((waited, new));

    stop.send(()).unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("an orderly stop is prompt")
        .unwrap();
    assert!(outcome.is_ok(), "an orderly stop: {outcome:?}");
}
