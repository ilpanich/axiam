//! Which provider links leave a password reset available (H-134, "first
//! password by reset mail"): every link of the account is to a plain OAuth2
//! provider, and the address was verified by AXIAM's own mail.

use super::*;
use axiam_core::models::federation::{
    CreateFederationConfig, CreateFederationLink, FederationProtocol, ProviderKind,
    UpdateFederationConfig,
};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, User};
use axiam_core::repository::{
    FederationConfigRepository, OrganizationRepository, TenantRepository,
};
use axiam_db::{
    SurrealFederationConfigRepository, SurrealFederationLinkRepository,
    SurrealOrganizationRepository, SurrealPasswordHistoryRepository,
    SurrealPasswordResetTokenRepository, SurrealRefreshTokenRepository, SurrealSessionRepository,
    SurrealTenantRepository, SurrealUserRepository, run_migrations,
};
use std::sync::atomic::Ordering;
use surrealdb::engine::local::{Db, Mem};

type Service = PasswordResetService<
    SurrealUserRepository<Db>,
    SurrealPasswordResetTokenRepository<Db>,
    SurrealFederationLinkRepository<Db>,
    SurrealPasswordHistoryRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
>;

/// The password a reset sets: random per process.
fn new_password() -> &'static str {
    static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VALUE.get_or_init(axiam_test_support::other_password)
}

struct World {
    db: surrealdb::Surreal<Db>,
    org: Uuid,
    tenant: Uuid,
    users: SurrealUserRepository<Db>,
    svc: Service,
}

/// One provider link of a test account.
#[derive(Clone, Copy, Debug)]
enum Link {
    OAuth2,
    Oidc,
    Saml,
    DisabledOidc,
    /// Facebook configured as OpenID Connect: the protocol decides, not the
    /// brand.
    FacebookAsOidc,
    /// An OAuth2 provider of another tenant, as one inherited from the
    /// organization is.
    InheritedOAuth2,
    InheritedOidc,
    /// The link's configuration no longer exists.
    ConfigurationMissing,
}

/// Every set of links, and whether a reset is available to an account with it.
const CASES: &[(&[Link], bool)] = &[
    (&[], true),
    (&[Link::OAuth2], true),
    (&[Link::OAuth2, Link::OAuth2], true),
    (&[Link::InheritedOAuth2], true),
    (&[Link::OAuth2, Link::Oidc], false),
    (&[Link::OAuth2, Link::Saml], false),
    (&[Link::Oidc], false),
    (&[Link::Saml], false),
    (&[Link::DisabledOidc], false),
    (&[Link::FacebookAsOidc], false),
    (&[Link::InheritedOidc], false),
    (&[Link::ConfigurationMissing], false),
    (&[Link::OAuth2, Link::ConfigurationMissing], false),
];

fn policy() -> PasswordPolicy {
    PasswordPolicy {
        min_length: 8,
        require_uppercase: true,
        require_lowercase: true,
        require_digits: true,
        require_symbols: false,
        password_history_count: 5,
        hibp_check_enabled: false,
    }
}

async fn world() -> World {
    let db = surrealdb::Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Org".into(),
            slug: "org".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let users = SurrealUserRepository::new(db.clone());
    let svc = PasswordResetService::new(
        users.clone(),
        SurrealPasswordResetTokenRepository::new(db.clone()),
        SurrealFederationLinkRepository::new(db.clone()),
        SurrealPasswordHistoryRepository::new(db.clone()),
        SurrealSessionRepository::new(db.clone()),
        SurrealRefreshTokenRepository::new(db.clone()),
        Arc::new(Semaphore::new(4)),
        5,
    );
    let mut w = World {
        db,
        org,
        tenant: Uuid::nil(),
        users,
        svc,
    };
    w.tenant = w.tenant("own").await;
    w
}

impl World {
    async fn tenant(&self, slug: &str) -> Uuid {
        SurrealTenantRepository::new(self.db.clone())
            .create(CreateTenant {
                organization_id: self.org,
                kind: TenantKind::Standard,
                name: slug.into(),
                slug: slug.into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id
    }

    /// An account with a verified address; `own_password` says whether it has
    /// a password of its own or was provisioned by a provider.
    async fn account(&self, name: &str, own_password: bool) -> User {
        let id = self
            .users
            .create(CreateUser {
                tenant_id: self.tenant,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: axiam_test_support::test_password(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        if !own_password {
            self.users
                .mark_federation_provisioned(self.tenant, id)
                .await
                .unwrap();
        }
        self.set_verified(id, true).await
    }

    async fn set_verified(&self, id: Uuid, verified: bool) -> User {
        self.users
            .update(
                self.tenant,
                id,
                UpdateUser {
                    email_verified_at: Some(verified.then(Utc::now)),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
    }

    async fn configuration(
        &self,
        tenant_id: Uuid,
        protocol: FederationProtocol,
        kind: Option<ProviderKind>,
    ) -> Uuid {
        SurrealFederationConfigRepository::new(self.db.clone())
            .create(CreateFederationConfig {
                id: None,
                encrypted_client_secret: None,
                tenant_id,
                provider: "Provider".into(),
                protocol,
                metadata_url: None,
                client_id: "client".into(),
                client_secret: Uuid::new_v4().to_string(),
                attribute_map: None,
                idp_signing_cert_pem: None,
                allowed_algorithms: None,
                native_login: None,
                token_exchange: None,
                provider_kind: kind,
                provider_slug: None,
                allow_tenant_inheritance: None,
                scopes: None,
                authorization_endpoint: None,
                token_endpoint: None,
                userinfo_endpoint: None,
                allowed_issuer_tenants: None,
                apple_team_id: None,
                apple_key_id: None,
                require_pkce: None,
                button_icon: None,
                allow_sha1_signatures: None,
                manages_accounts: None,
                idp_metadata_signing_cert_pem: None,
                idp_entity_id: None,
                extra_acs_urls: None,
            })
            .await
            .unwrap()
            .id
    }

    async fn link(&self, user_id: Uuid, link: Link) {
        use FederationProtocol::{OAuth2, OidcConnect, Saml};
        let config = match link {
            Link::OAuth2 => self.configuration(self.tenant, OAuth2, None).await,
            Link::Oidc => self.configuration(self.tenant, OidcConnect, None).await,
            Link::Saml => self.configuration(self.tenant, Saml, None).await,
            Link::FacebookAsOidc => {
                self.configuration(self.tenant, OidcConnect, Some(ProviderKind::Facebook))
                    .await
            }
            Link::DisabledOidc => {
                let id = self.configuration(self.tenant, OidcConnect, None).await;
                SurrealFederationConfigRepository::new(self.db.clone())
                    .update(
                        self.tenant,
                        id,
                        UpdateFederationConfig {
                            enabled: Some(false),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                id
            }
            Link::InheritedOAuth2 | Link::InheritedOidc => {
                let owner = self.tenant(&Uuid::new_v4().to_string()).await;
                let protocol = if matches!(link, Link::InheritedOAuth2) {
                    OAuth2
                } else {
                    OidcConnect
                };
                self.configuration(owner, protocol, None).await
            }
            Link::ConfigurationMissing => Uuid::new_v4(),
        };
        SurrealFederationLinkRepository::new(self.db.clone())
            .create(CreateFederationLink {
                tenant_id: self.tenant,
                user_id,
                federation_config_id: config,
                external_subject: Uuid::new_v4().to_string(),
                external_email: None,
            })
            .await
            .unwrap();
    }

    /// A live reset link, written past the request's rule.
    async fn plant(&self, user_id: Uuid) -> String {
        let raw = token::generate_refresh_token();
        SurrealPasswordResetTokenRepository::new(self.db.clone())
            .create(CreatePasswordResetToken {
                tenant_id: self.tenant,
                user_id,
                token_hash: token::hash_refresh_token(&raw),
                expires_at: Utc::now() + Duration::hours(1),
            })
            .await
            .unwrap();
        raw
    }

    async fn request(&self, email: &str) -> Option<String> {
        self.svc
            .initiate_reset(self.tenant, email, 1, &Peppers::default())
            .await
            .unwrap()
            .map(|(raw, ..)| raw)
    }

    async fn redeem(&self, raw: &str) -> AxiamResult<Uuid> {
        self.svc
            .confirm_reset(
                self.tenant,
                raw,
                new_password(),
                &policy(),
                &Peppers::default(),
                None,
            )
            .await
    }

    async fn history_rows(&self, user_id: Uuid) -> usize {
        SurrealPasswordHistoryRepository::new(self.db.clone())
            .get_recent(self.tenant, user_id, 50)
            .await
            .unwrap()
            .len()
    }

    /// Asserts that redeeming `raw` is answered as an invalid link, spends it,
    /// and writes nothing.
    async fn assert_refused_and_spent(&self, raw: &str, user_id: Uuid, what: &str) {
        let before = self.users.get_by_id(self.tenant, user_id).await.unwrap();
        let history = self.history_rows(user_id).await;
        for attempt in ["first", "second"] {
            let answer = self.redeem(raw).await;
            assert!(
                matches!(
                    &answer,
                    Err(AxiamError::Validation { message })
                        if *message == AuthError::ResetTokenInvalid.to_string()
                ),
                "{what}, {attempt} use: {answer:?}"
            );
        }
        let after = self.users.get_by_id(self.tenant, user_id).await.unwrap();
        assert_eq!(after.password_hash, before.password_hash, "{what}: hash");
        assert_eq!(
            after.credential_version, before.credential_version,
            "{what}"
        );
        assert_eq!(self.history_rows(user_id).await, history, "{what}: history");
    }
}

#[tokio::test]
async fn a_reset_is_requested_only_when_every_link_is_plain_oauth2() {
    let w = world().await;
    let mut wrong = Vec::new();
    for (n, (links, available)) in CASES.iter().enumerate() {
        for own_password in [true, false] {
            let user = w
                .account(&format!("u{n}-{own_password}"), own_password)
                .await;
            for link in *links {
                w.link(user.id, *link).await;
            }
            let before = w.svc.dummy_verify_count.load(Ordering::SeqCst);
            let mailed = w.request(&user.email).await.is_some();
            assert_eq!(
                w.svc.dummy_verify_count.load(Ordering::SeqCst) - before,
                1,
                "{links:?}: exactly one dummy verify"
            );
            if mailed != *available {
                wrong.push(format!("{links:?}, own password {own_password}: {mailed}"));
            }
        }
    }
    assert!(wrong.is_empty(), "wrong outcome: {wrong:#?}");
}

#[tokio::test]
async fn a_reset_is_redeemed_only_when_every_link_is_plain_oauth2() {
    let w = world().await;
    for (n, (links, available)) in CASES.iter().enumerate() {
        for own_password in [true, false] {
            let user = w
                .account(&format!("u{n}-{own_password}"), own_password)
                .await;
            for link in *links {
                w.link(user.id, *link).await;
            }
            let raw = w.plant(user.id).await;
            let what = format!("{links:?}, own password {own_password}");
            if *available {
                let answer = w.redeem(&raw).await;
                assert_eq!(answer.expect(&what), user.id);
                let after = w.users.get_by_id(w.tenant, user.id).await.unwrap();
                assert!(after.credential_changed_at.is_some(), "{what}");
                let kept = SurrealFederationLinkRepository::new(w.db.clone())
                    .get_by_user_id(w.tenant, user.id)
                    .await
                    .unwrap();
                assert_eq!(kept.len(), links.len(), "{what}: the links are kept");
            } else {
                w.assert_refused_and_spent(&raw, user.id, &what).await;
            }
        }
    }
}

/// A link to a provider that excludes a reset, made after the mail was
/// requested, and a verification lost since.
#[tokio::test]
async fn a_reset_is_judged_again_when_it_is_redeemed() {
    let w = world().await;

    let user = w.account("later-link", false).await;
    w.link(user.id, Link::OAuth2).await;
    let raw = w.request(&user.email).await.expect("a reset mail");
    w.link(user.id, Link::Oidc).await;
    w.assert_refused_and_spent(&raw, user.id, "an OIDC link added since")
        .await;

    let user = w.account("lost-verification", false).await;
    w.link(user.id, Link::OAuth2).await;
    let raw = w.request(&user.email).await.expect("a reset mail");
    w.set_verified(user.id, false).await;
    w.assert_refused_and_spent(&raw, user.id, "the verification lost since")
        .await;
}

/// For an account without a link the redemption does not ask for a verified
/// address, as before.
#[tokio::test]
async fn a_link_free_account_redeems_without_a_verified_address() {
    let w = world().await;
    let user = w.account("no-links", true).await;
    w.set_verified(user.id, false).await;
    let raw = w.plant(user.id).await;
    w.redeem(&raw).await.expect("as before");
}

/// The address a provider reported is not one AXIAM verified, and the
/// placeholder of a provider that reported none is no mailbox at all.
#[tokio::test]
async fn no_reset_is_mailed_to_an_unverified_or_made_up_address() {
    let w = world().await;

    let user = w.account("unverified", false).await;
    w.link(user.id, Link::OAuth2).await;
    w.set_verified(user.id, false).await;
    assert!(w.request(&user.email).await.is_none(), "not verified");

    for (name, host) in [("lower", "federated.local"), ("upper", "Federated.LOCAL")] {
        let user = w.account(name, false).await;
        w.link(user.id, Link::OAuth2).await;
        let email = format!("{name}.{}@{host}", Uuid::new_v4());
        w.users
            .update(
                w.tenant,
                user.id,
                UpdateUser {
                    email: Some(email.clone()),
                    email_verified_at: Some(Some(Utc::now())),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(w.request(&email).await.is_none(), "{email}");
        let raw = w.plant(user.id).await;
        w.assert_refused_and_spent(&raw, user.id, &email).await;
    }
}

/// The first password ends "no password of its own": wrong passwords count
/// from now on (S2-R1).
#[tokio::test]
async fn the_first_password_makes_wrong_passwords_count() {
    let w = world().await;
    let user = w.account("first", false).await;
    w.link(user.id, Link::OAuth2).await;
    let fail = || async {
        w.users
            .increment_failed_logins(w.tenant, user.id, 5, 300, 1.0, 3600)
            .await
            .unwrap();
        w.users
            .get_by_id(w.tenant, user.id)
            .await
            .unwrap()
            .failed_login_attempts
    };
    assert_eq!(fail().await, 0, "no password: nothing to guess");
    let raw = w.request(&user.email).await.expect("a reset mail");
    w.redeem(&raw).await.unwrap();
    assert_eq!(fail().await, 1, "a password of its own is counted");
}

/// Counts the reads a request makes; everything else is out of its reach.
#[derive(Clone)]
struct Counting<R> {
    inner: R,
    reads: Arc<std::sync::atomic::AtomicUsize>,
}

impl<R> Counting<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            reads: Arc::default(),
        }
    }

    fn count(&self) {
        self.reads.fetch_add(1, Ordering::SeqCst);
    }
}

impl UserRepository for Counting<SurrealUserRepository<Db>> {
    async fn create(&self, _: CreateUser) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn get_by_id(&self, _: Uuid, _: Uuid) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn get_by_username(&self, _: Uuid, _: &str) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn get_by_email(&self, tenant_id: Uuid, email: &str) -> AxiamResult<User> {
        self.count();
        self.inner.get_by_email(tenant_id, email).await
    }
    async fn update(&self, _: Uuid, _: Uuid, _: UpdateUser) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn delete(&self, _: Uuid, _: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn update_totp_step(&self, _: Uuid, _: Uuid, _: u64) -> AxiamResult<bool> {
        unimplemented!()
    }
    async fn list(
        &self,
        _: Uuid,
        _: axiam_core::repository::Pagination,
    ) -> AxiamResult<axiam_core::repository::PaginatedResult<User>> {
        unimplemented!()
    }
    async fn increment_failed_logins(
        &self,
        _: Uuid,
        _: Uuid,
        _: u32,
        _: i64,
        _: f64,
        _: i64,
    ) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn anonymize_user(&self, _: Uuid, _: Uuid, _: &str, _: &str) -> AxiamResult<()> {
        unimplemented!()
    }
}

impl FederationLinkRepository for Counting<SurrealFederationLinkRepository<Db>> {
    async fn create(
        &self,
        _: CreateFederationLink,
    ) -> AxiamResult<axiam_core::models::federation::FederationLink> {
        unimplemented!()
    }
    async fn get_by_external_subject(
        &self,
        _: Uuid,
        _: Uuid,
        _: &str,
    ) -> AxiamResult<axiam_core::models::federation::FederationLink> {
        unimplemented!()
    }
    async fn get_by_user_id(
        &self,
        _: Uuid,
        _: Uuid,
    ) -> AxiamResult<Vec<axiam_core::models::federation::FederationLink>> {
        unimplemented!()
    }
    async fn link_protocols(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<LinkProtocols> {
        self.count();
        self.inner.link_protocols(tenant_id, user_id).await
    }
    async fn delete(&self, _: Uuid, _: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
}

/// Unknown address, every excluded kind of account and the one that qualifies
/// cost the same before the decision: one verify, one lookup, one link read.
#[tokio::test]
async fn every_request_does_the_same_work_before_it_is_decided() {
    let w = world().await;
    let mut addresses = vec![("unknown".to_owned(), "nobody@example.com".to_owned())];
    for (name, links) in [
        ("none", &[][..]),
        ("oauth2", &[Link::OAuth2]),
        ("oidc", &[Link::Oidc]),
        ("saml", &[Link::Saml]),
    ] {
        let user = w.account(name, false).await;
        for link in links {
            w.link(user.id, *link).await;
        }
        addresses.push((name.into(), user.email));
    }
    let unverified = w.account("unverified", true).await;
    w.set_verified(unverified.id, false).await;
    addresses.push(("unverified".into(), unverified.email));
    let locked = w.account("locked", true).await;
    w.users
        .update(
            w.tenant,
            locked.id,
            UpdateUser {
                status: Some(axiam_core::models::user::UserStatus::Locked),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    addresses.push(("locked".into(), locked.email));
    let directory = w.account("directory", true).await;
    w.users
        .mark_directory_account(w.tenant, directory.id, "entry")
        .await
        .unwrap();
    addresses.push(("directory".into(), directory.email));

    for (what, email) in addresses {
        let users = Counting::new(w.users.clone());
        let links = Counting::new(SurrealFederationLinkRepository::new(w.db.clone()));
        let svc = PasswordResetService::new(
            users.clone(),
            SurrealPasswordResetTokenRepository::new(w.db.clone()),
            links.clone(),
            SurrealPasswordHistoryRepository::new(w.db.clone()),
            SurrealSessionRepository::new(w.db.clone()),
            SurrealRefreshTokenRepository::new(w.db.clone()),
            Arc::new(Semaphore::new(4)),
            5,
        );
        let found = svc
            .find_resettable(w.tenant, &email, &Peppers::default())
            .await
            .unwrap();
        assert_eq!(
            found.is_some(),
            matches!(what.as_str(), "none" | "oauth2"),
            "{what}"
        );
        assert_eq!(
            (
                svc.dummy_verify_count.load(Ordering::SeqCst),
                users.reads.load(Ordering::SeqCst),
                links.reads.load(Ordering::SeqCst),
            ),
            (1, 1, 1),
            "{what}: verifies, user lookups, link reads"
        );
    }
}
