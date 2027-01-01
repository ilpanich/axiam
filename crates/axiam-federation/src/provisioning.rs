//! The first sign-in of an external identity, shared by every way in that can
//! create an account for one: OIDC (Apple, native sign-in and external token
//! exchange included), OAuth2 social sign-in and SAML. A name or an address
//! that is taken is therefore answered the same way through each of them, and
//! none joins an account that is there already. The refusal names that account
//! to the caller ([`LinkCandidate`]), so that a browser callback can offer the
//! person to sign in to it and link the provider then.

use axiam_auth::new_account::NewAccountGate;
use axiam_core::error::AxiamError;
use axiam_core::models::federation::CreateFederationLink;
use axiam_core::models::user::{CreateUser, PLACEHOLDER_EMAIL_DOMAIN};
use axiam_core::repository::{FederationLinkRepository, UserRepository};
use tracing::{info, warn};
use uuid::Uuid;

use crate::error::{FederationError, LinkCandidate};
use crate::oidc::FederationCallbackResult;
use crate::subject::made_under_raw_subject;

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
    /// Refuse an account that the token exchange of an earlier release made for
    /// whoever has this value as raw `sub` ([`made_under_raw_subject`]).
    pub(crate) refuse_raw_link: bool,
}

/// The account to create for an identity that has none.
pub(crate) struct NewAccount {
    pub(crate) user_id: Uuid,
    /// The mapped username; a variant of it is stored if it is taken.
    pub(crate) username: String,
    pub(crate) email: String,
    /// The address recorded on the link.
    pub(crate) link_email: Option<String>,
    /// The provider's name for the person, for an offer to link instead.
    pub(crate) person: Option<String>,
    /// Whether the provider says that the subject changes with each sign-in (a
    /// `transient` SAML NameID). A link to it would never be found again.
    pub(crate) transient_subject: bool,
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

                if self.refuse_raw_link && made_under_raw_subject(&link, &user) {
                    warn!(
                        %tenant_id,
                        federation_config_id = %self.config_id,
                        federation_link_id = %link.id,
                        user_id = %user.id,
                        "federated sign-in refused: the subject is linked to an account that \
                         an earlier token exchange made for a person whose 'sub' has this \
                         value; delete that account or its link to let this person in"
                    );
                    return Err(FederationError::ProvisioningConflict {
                        reason: "the subject is the raw 'sub' of another account's link".into(),
                        candidate: None,
                    });
                }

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
            person,
            transient_subject,
            metadata,
        } = account;
        let conflict = |reason: String, holder: Uuid, address: &str| {
            // Only the address the provider reported can be offered: not one a
            // `user.pre_create` reactor put in its place, and not a made-up one.
            let made_up = address
                .rsplit_once('@')
                .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(PLACEHOLDER_EMAIL_DOMAIN));
            let candidate = if address != email || made_up {
                None
            } else if transient_subject {
                warn!(
                    %tenant_id,
                    federation_config_id = %self.config_id,
                    "the SAML provider sent a transient NameID although a persistent one was \
                     asked for; a link to it could not be found again, so none is offered"
                );
                None
            } else {
                Some(Box::new(LinkCandidate {
                    target_user_id: holder,
                    external_subject: self.external_subject.to_owned(),
                    email: email.clone(),
                    display_name: person.clone().filter(|p| {
                        !p.trim().is_empty() && !p.trim().eq_ignore_ascii_case(email.trim())
                    }),
                }))
            };
            FederationError::ProvisioningConflict { reason, candidate }
        };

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
        if let Some(holder) = self.holder_of(&email).await? {
            return Err(conflict(
                "the address is another account's".into(),
                holder,
                &email,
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
                if create_user.username != candidate
                    && self.username_in_use(&create_user.username).await?
                {
                    Err(AxiamError::AlreadyExists {
                        entity: "user".into(),
                    })
                } else {
                    self.user_repo
                        .create_with_id(user_id, create_user.clone())
                        .await
                }
            };
            match created {
                Ok(user) => break user,
                Err(e @ AxiamError::AlreadyExists { .. }) => {
                    // The mapped email is another account's. Its own variant so
                    // native sign-in can answer it as a refusal (F4-W2-10) and
                    // the browser callback as a 409 (U-2a).
                    if let Some(holder) = self.holder_of(&create_user.email).await? {
                        return Err(conflict(
                            format!("Failed to create user: {e}"),
                            holder,
                            &create_user.email,
                        ));
                    }
                    if renamed == USERNAME_VARIANT_ATTEMPTS {
                        return Err(FederationError::ProvisioningFailed(
                            "no free variant of the mapped username was found".into(),
                        ));
                    }
                    renamed += 1;
                    candidate = username_variant(&username);
                }
                Err(AxiamError::ServiceUnavailable(msg)) => {
                    return Err(FederationError::Overloaded(msg));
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

    /// The account whose address `email` is, if any — what tells a
    /// provisioning conflict on the address (refused) from one on the username
    /// alone (renamed).
    async fn holder_of(&self, email: &str) -> Result<Option<Uuid>, FederationError> {
        match self.user_repo.get_by_email(self.tenant_id, email).await {
            Ok(holder) => Ok(Some(holder.id)),
            Err(AxiamError::NotFound { .. }) => Ok(None),
            Err(e) => Err(FederationError::ProvisioningFailed(format!(
                "Failed to look up the address: {e}"
            ))),
        }
    }

    /// Whether `username` is taken: another account's, in any letter case, or
    /// another account's address, which a sign-in by that address would then
    /// resolve to (TA-02, N-072).
    async fn username_in_use(&self, username: &str) -> Result<bool, FederationError> {
        self.user_repo
            .find_identity_collision(self.tenant_id, &[username.to_owned()])
            .await
            .map(|collision| collision.is_some())
            .map_err(|e| {
                FederationError::ProvisioningFailed(format!("Failed to look up the username: {e}"))
            })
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
