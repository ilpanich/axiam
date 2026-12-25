//! The first sign-in of an external identity, shared by every way in that can
//! create an account for one: OIDC (Apple, native sign-in and external token
//! exchange included), OAuth2 social sign-in and SAML. A name or an address
//! that is taken is therefore answered the same way through each of them, and
//! none joins an account that is there already.

use axiam_auth::new_account::NewAccountGate;
use axiam_core::error::AxiamError;
use axiam_core::models::federation::CreateFederationLink;
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{FederationLinkRepository, UserRepository};
use tracing::info;
use uuid::Uuid;

use crate::error::FederationError;
use crate::oidc::FederationCallbackResult;

/// How many variants of a taken username a first federated sign-in tries.
const USERNAME_VARIANT_ATTEMPTS: u32 = 3;

/// `username` with a short random suffix: a candidate for a newcomer whose
/// mapped username another account already holds.
fn username_variant(username: &str) -> String {
    let suffix = Uuid::new_v4().simple().to_string();
    format!("{username}-{}", &suffix[..8])
}

/// One external identity in one tenant.
pub(crate) struct Provisioning<'a, FL, UR> {
    pub(crate) link_repo: &'a FL,
    pub(crate) user_repo: &'a UR,
    pub(crate) tenant_id: Uuid,
    pub(crate) config_id: Uuid,
    pub(crate) external_subject: &'a str,
}

/// The account to create for an identity that has none.
pub(crate) struct NewAccount {
    pub(crate) user_id: Uuid,
    /// The mapped username; a variant of it is stored if it is taken.
    pub(crate) username: String,
    pub(crate) email: String,
    /// The address recorded on the link.
    pub(crate) link_email: Option<String>,
    pub(crate) metadata: serde_json::Value,
}

impl<FL, UR> Provisioning<'_, FL, UR>
where
    FL: FederationLinkRepository,
    UR: UserRepository,
{
    /// The account the identity is linked to, or a new one for it.
    pub(crate) async fn link_or_create(
        &self,
        account: NewAccount,
        gate: &NewAccountGate,
    ) -> Result<FederationCallbackResult, FederationError> {
        match self.linked_account().await? {
            Some(existing) => Ok(existing),
            None => self.create(account, gate).await,
        }
    }

    /// The account the identity is linked to, if any.
    async fn linked_account(&self) -> Result<Option<FederationCallbackResult>, FederationError> {
        let tenant_id = self.tenant_id;
        let existing_link = self
            .link_repo
            .get_by_external_subject(tenant_id, self.config_id, self.external_subject)
            .await;

        match existing_link {
            Ok(link) => {
                let user = self
                    .user_repo
                    .get_by_id(tenant_id, link.user_id)
                    .await
                    .map_err(|e| {
                        FederationError::ProvisioningFailed(format!(
                            "Failed to fetch linked user: {e}"
                        ))
                    })?;

                info!(
                    tenant_id = %tenant_id,
                    user_id = %user.id,
                    external_subject = %self.external_subject,
                    "Returning existing federated user"
                );

                Ok(Some(FederationCallbackResult {
                    user,
                    federation_link: link,
                    newly_provisioned: false,
                    // Set by the caller that owns the assertion: this function
                    // links an identity and never sees a token.
                    upstream_auth_time: None,
                }))
            }
            Err(AxiamError::NotFound { .. }) => Ok(None),
            Err(e) => Err(FederationError::ProvisioningFailed(format!(
                "Failed to check existing federation link: {e}"
            ))),
        }
    }

    async fn create(
        &self,
        account: NewAccount,
        gate: &NewAccountGate,
    ) -> Result<FederationCallbackResult, FederationError> {
        let tenant_id = self.tenant_id;
        let NewAccount {
            user_id,
            username,
            email,
            link_email,
            metadata,
        } = account;

        // Deliberately v4, not `new_id()`: a non-usable password must still be
        // unguessable, and v7 trades randomness for a sortable timestamp.
        // See `axiam_core::id` — v7 is for identifiers, never for secrets.
        let random_password = Uuid::new_v4().to_string();

        // U-bundle review L6: a username is not an account's identity, an
        // email is. When the mapped username alone is taken (by an account
        // with another address), the newcomer gets a free variant of it rather
        // than the refusal meant for an address that already has an account
        // ("not linked, sign in with your password"), which would send them to
        // sign in as somebody else.
        //
        // PC-1: `gate` is asked about the account as it would be stored,
        // so what is already known to be taken is settled first, and its
        // mutation is held to the same uniqueness as every account.
        if self.email_in_use(&email).await? {
            return Err(FederationError::ProvisioningConflict(
                "the address is another account's".into(),
            ));
        }
        let mut candidate = username.clone();
        let mut renamed = 0;
        let user = loop {
            let mut create_user = CreateUser {
                tenant_id,
                username: candidate.clone(),
                email: email.clone(),
                password: random_password.clone(),
                metadata: Some(metadata.clone()),
            };
            let created = if self.username_in_use(&candidate).await? {
                Err(AxiamError::AlreadyExists {
                    entity: "user".into(),
                })
            } else {
                gate.ask(user_id, &mut create_user)
                    .await
                    .map_err(FederationError::SignInRefused)?;
                // Another request may have provisioned this identity while the
                // reactors were deciding; its account is then the answer.
                if let Some(existing) = self.linked_account().await? {
                    return Ok(existing);
                }
                self.user_repo
                    .create_with_id(user_id, create_user.clone())
                    .await
            };
            match created {
                Ok(user) => break user,
                Err(AxiamError::AlreadyExists { .. })
                    if !self.email_in_use(&create_user.email).await? =>
                {
                    if renamed == USERNAME_VARIANT_ATTEMPTS {
                        return Err(FederationError::ProvisioningFailed(
                            "no free variant of the mapped username was found".into(),
                        ));
                    }
                    renamed += 1;
                    candidate = username_variant(&username);
                }
                // The mapped email is another account's. Its own variant so
                // native sign-in can answer it as a refusal (F4-W2-10) and the
                // browser callback as a 409 (U-2a).
                Err(e @ AxiamError::AlreadyExists { .. }) => {
                    return Err(FederationError::ProvisioningConflict(format!(
                        "Failed to create user: {e}"
                    )));
                }
                Err(e) => {
                    return Err(FederationError::ProvisioningFailed(format!(
                        "Failed to create user: {e}"
                    )));
                }
            }
        };
        if renamed > 0 {
            info!(
                tenant_id = %tenant_id,
                user_id = %user.id,
                "federated sign-in: the mapped username was taken by another account; \
                 provisioned under a variant of it"
            );
        }
        self.mark_federation_provisioned(user.id).await;

        let create_link = CreateFederationLink {
            tenant_id,
            user_id: user.id,
            federation_config_id: self.config_id,
            external_subject: self.external_subject.to_string(),
            external_email: link_email,
        };

        let link = self.link_repo.create(create_link).await.map_err(|e| {
            FederationError::ProvisioningFailed(format!("Failed to create federation link: {e}"))
        })?;

        info!(
            tenant_id = %tenant_id,
            user_id = %user.id,
            external_subject = %self.external_subject,
            "Provisioned new federated user"
        );

        Ok(FederationCallbackResult {
            user,
            federation_link: link,
            newly_provisioned: true,
            upstream_auth_time: None,
        })
    }

    /// Whether `email` is already an account's address — what tells a
    /// provisioning conflict on the address (refused) from one on the username
    /// alone (renamed).
    async fn email_in_use(&self, email: &str) -> Result<bool, FederationError> {
        match self.user_repo.get_by_email(self.tenant_id, email).await {
            Ok(_) => Ok(true),
            Err(AxiamError::NotFound { .. }) => Ok(false),
            Err(e) => Err(FederationError::ProvisioningFailed(format!(
                "Failed to look up the address: {e}"
            ))),
        }
    }

    /// Whether `username` is already an account's.
    async fn username_in_use(&self, username: &str) -> Result<bool, FederationError> {
        match self
            .user_repo
            .get_by_username(self.tenant_id, username)
            .await
        {
            Ok(_) => Ok(true),
            Err(AxiamError::NotFound { .. }) => Ok(false),
            Err(e) => Err(FederationError::ProvisioningFailed(format!(
                "Failed to look up the username: {e}"
            ))),
        }
    }

    /// Record that a just-provisioned account came from a federated sign-in
    /// (U-bundle review L3, schema v128). The account exists either way; a
    /// failure here leaves it reading as an account with a password, which the
    /// link step-up then asks for, and is logged.
    async fn mark_federation_provisioned(&self, user_id: Uuid) {
        if let Err(error) = self
            .user_repo
            .mark_federation_provisioned(self.tenant_id, user_id)
            .await
        {
            tracing::warn!(
                tenant_id = %self.tenant_id,
                %user_id,
                %error,
                "federated provisioning: the federation marker was not recorded"
            );
        }
    }
}
