//! The repositories of this crate that seal a value themselves, behind one
//! interface, so that a test can go through all of them.
//!
//! Every secret is made at run time, and no assertion prints one.
#![allow(dead_code)] // no single test uses all of it

use axiam_core::at_rest::AtRestKeyring;
use axiam_core::error::AxiamResult;
use axiam_core::models::ciba::{CibaDeliveryMode, CibaPingCredentials, CreateCibaRequest};
use axiam_core::models::directory::{DirectoryKind, NewDirectoryConfig};
use axiam_core::models::email::{
    ApiProviderConfig, ProviderConfig, SetOrgEmailConfig, SetTenantEmailOverride, SmtpConfig,
};
use axiam_core::models::scim_target::{
    DeprovisionPolicy, NewScimTarget, ScimTargetAuth, ScimTargetScope, UserNameSource,
};
use axiam_core::models::ssf::{
    NewSsfStream, SsfDeliveryMethod, SsfEventType, SsfStreamStatus, SsfSubjectFormat,
};
use axiam_core::repository::{
    CibaRequestRepository, DirectoryConfigRepository, EmailConfigRepository, ScimTargetRepository,
    SsfStreamRepository,
};
use axiam_db::SurrealEmailConfigRepository;
use axiam_db::repository::{
    SurrealCibaRequestRepository, SurrealDirectoryConfigRepository, SurrealScimTargetRepository,
    SurrealSsfStreamRepository,
};
use chrono::{Duration, Utc};
use surrealdb::{Connection, Surreal};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    /// The organization's SMTP password. The owner is the organization.
    EmailSmtp,
    /// A tenant's API key.
    EmailApi,
    Directory,
    Scim,
    Ssf,
    Ciba,
}

impl Store {
    pub const ALL: [Self; 6] = [
        Self::EmailSmtp,
        Self::EmailApi,
        Self::Directory,
        Self::Scim,
        Self::Ssf,
        Self::Ciba,
    ];

    /// The table, its nonce and its ciphertext column.
    pub fn columns(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::EmailSmtp => (
                "email_config",
                "smtp_password_nonce",
                "smtp_password_ciphertext",
            ),
            Self::EmailApi => ("email_config", "api_key_nonce", "api_key_ciphertext"),
            Self::Directory => (
                "directory_config",
                "bind_secret_nonce",
                "bind_secret_ciphertext",
            ),
            Self::Scim => ("scim_target", "cred_nonce", "cred_ciphertext"),
            Self::Ssf => ("ssf_stream", "auth_header_nonce", "auth_header_ciphertext"),
            Self::Ciba => ("ciba_request", "ping_nonce", "ping_ciphertext"),
        }
    }

    /// The column that names the owner given to [`Self::create`].
    pub fn owner_column(self) -> &'static str {
        match self {
            Self::EmailSmtp | Self::EmailApi => "scope_id",
            _ => "tenant_id",
        }
    }

    /// Store `secret` for `owner`. Gives the id to read it with.
    pub async fn create<C: Connection>(
        self,
        db: &Surreal<C>,
        ring: &AtRestKeyring,
        owner: Uuid,
        secret: &str,
    ) -> AxiamResult<Uuid> {
        let ring = Some(ring.clone());
        match self {
            Self::EmailSmtp => {
                let provider = ProviderConfig::Smtp(SmtpConfig {
                    host: "smtp.example.com".into(),
                    port: 587,
                    username: "mailer".into(),
                    password: secret.into(),
                    starttls: true,
                });
                let config = SetOrgEmailConfig {
                    enabled: true,
                    from_name: "AXIAM".into(),
                    from_email: "noreply@example.com".into(),
                    reply_to: None,
                    provider,
                };
                email(db, ring).set_org_config(owner, config).await?;
                Ok(owner)
            }
            Self::EmailApi => {
                let provider = ProviderConfig::Resend(ApiProviderConfig {
                    api_key: secret.into(),
                    api_url: None,
                });
                let config = SetTenantEmailOverride {
                    provider: Some(provider),
                    ..Default::default()
                };
                email(db, ring).set_tenant_override(owner, config).await?;
                Ok(owner)
            }
            Self::Directory => {
                let repo = SurrealDirectoryConfigRepository::new(db.clone(), ring);
                Ok(repo.create(directory(owner, Some(secret))).await?.id)
            }
            Self::Scim => {
                let repo = SurrealScimTargetRepository::new(db.clone(), ring);
                let target = NewScimTarget {
                    tenant_id: owner,
                    name: "Downstream".into(),
                    base_url: "https://scim.example.com/v2".into(),
                    enabled: true,
                    auth: ScimTargetAuth::Bearer,
                    credential: Zeroizing::new(secret.into()),
                    scope: ScimTargetScope::AllUsers,
                    push_groups: false,
                    user_name_from: UserNameSource::Username,
                    deprovision: DeprovisionPolicy::Deactivate,
                };
                Ok(repo.create(target).await?.id)
            }
            Self::Ssf => {
                let repo = SurrealSsfStreamRepository::new(db.clone(), ring);
                let stream = NewSsfStream {
                    tenant_id: owner,
                    receiver_client_id: "receiver".into(),
                    audience: format!("https://rp.example.com/{}", Uuid::new_v4()),
                    description: None,
                    delivery_method: SsfDeliveryMethod::Push,
                    endpoint_url: Some("https://rp.example.com/events".into()),
                    authorization_header: Some(Zeroizing::new(secret.into())),
                    events_allowed: SsfEventType::ALL.to_vec(),
                    events_requested: SsfEventType::ALL.to_vec(),
                    subject_format: SsfSubjectFormat::IssSub,
                    status: SsfStreamStatus::Enabled,
                    status_reason: None,
                };
                Ok(repo.create(stream).await?.id)
            }
            Self::Ciba => {
                let repo = SurrealCibaRequestRepository::new(db.clone(), ring);
                let request = CreateCibaRequest {
                    tenant_id: owner,
                    client_id: "ciba_client".into(),
                    auth_req_id_hash: format!(
                        "{}{}",
                        Uuid::new_v4().simple(),
                        Uuid::new_v4().simple()
                    ),
                    user_id: Some(Uuid::new_v4()),
                    scopes: vec!["openid".into()],
                    binding_message: None,
                    acr_values: Vec::new(),
                    resource: None,
                    delivery_mode: CibaDeliveryMode::Ping,
                    ping: Some(CibaPingCredentials {
                        auth_req_id: Uuid::new_v4().to_string(),
                        client_notification_token: secret.into(),
                    }),
                    interval_secs: 5,
                    expires_at: Utc::now() + Duration::minutes(5),
                };
                Ok(repo.create(request).await?.id)
            }
        }
    }

    /// The secret, by the way the server reads it.
    pub async fn read<C: Connection>(
        self,
        db: &Surreal<C>,
        ring: &AtRestKeyring,
        owner: Uuid,
        id: Uuid,
    ) -> AxiamResult<String> {
        let ring = Some(ring.clone());
        let secret = match self {
            Self::EmailSmtp => {
                let config = email(db, ring).get_org_config(owner).await?;
                match config.expect("a configuration").provider {
                    ProviderConfig::Smtp(smtp) => smtp.password,
                    _ => unreachable!("stored as SMTP"),
                }
            }
            Self::EmailApi => {
                let config = email(db, ring).get_tenant_override(owner).await?;
                match config.expect("an override").provider {
                    Some(ProviderConfig::Resend(api)) => api.api_key,
                    _ => unreachable!("stored as an API provider"),
                }
            }
            Self::Directory => SurrealDirectoryConfigRepository::new(db.clone(), ring)
                .decrypt_bind_secret(owner)
                .await?
                .to_string(),
            Self::Scim => SurrealScimTargetRepository::new(db.clone(), ring)
                .decrypt_credential(owner, id)
                .await?
                .expect("a credential")
                .to_string(),
            Self::Ssf => SurrealSsfStreamRepository::new(db.clone(), ring)
                .decrypt_authorization_header(owner, id)
                .await?
                .expect("a header")
                .to_string(),
            Self::Ciba => {
                SurrealCibaRequestRepository::new(db.clone(), ring)
                    .ping_credentials(owner, id)
                    .await?
                    .expect("ping credentials")
                    .client_notification_token
            }
        };
        Ok(secret)
    }
}

fn email<C: Connection>(
    db: &Surreal<C>,
    ring: Option<AtRestKeyring>,
) -> SurrealEmailConfigRepository<C> {
    SurrealEmailConfigRepository::new(db.clone(), ring.expect("a key"))
}

/// A directory configuration; the same but for the secret on every call.
pub fn directory(tenant_id: Uuid, secret: Option<&str>) -> NewDirectoryConfig {
    NewDirectoryConfig {
        tenant_id,
        enabled: true,
        kind: DirectoryKind::ActiveDirectory,
        url: "ldaps://dc.example.com:636".into(),
        start_tls: false,
        bind_dn: "CN=svc,DC=example,DC=com".into(),
        bind_secret: secret.map(|s| Zeroizing::new(s.into())),
        base_dn: "DC=example,DC=com".into(),
        user_filter: "(sAMAccountName={username})".into(),
        user_attribute_map: DirectoryKind::ActiveDirectory.default_user_attribute_map(),
        group_base_dn: None,
        group_filter: None,
        group_member_attribute: "memberOf".into(),
        group_nesting_depth: 4,
        group_mappings: Vec::new(),
        sync_interval_secs: 900,
        link_deletion_grace_days: 7,
        jit_provisioning: true,
        trust_anchors_pem: Vec::new(),
    }
}
