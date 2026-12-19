//! The one routine that ends every credential of an account (SB-14, audit
//! leads N12, N13 and N14).
//!
//! Three paths remove an account: an administrator's `DELETE
//! /api/v1/users/{id}`, the Art. 17 purge, and an identity provider's `DELETE
//! /scim/v2/Users/{id}`. Each used to enumerate the credential stores by hand,
//! and each list had a different hole: the administrator's delete and the
//! purge left the OPAQUE record (a password equivalent), the purge left the
//! SCIM provisioning tokens, and the SCIM delete left the certificates,
//! passkeys, federation links and authorization edges. A store added later
//! would have had to be remembered three times.
//!
//! [`end_subject_credentials`] is now the only list. Each path supplies the
//! stores through [`SubjectCredentialStores`]; the steps, and their order, are
//! here. Every step is fail-closed: an error aborts the routine, and the caller
//! must not tombstone or anonymize the account (nor write an erasure proof)
//! until it has returned `Ok`. Every step is idempotent, so a retried removal
//! is safe.
//!
//! The routine runs **before** the tombstone, because the certificate
//! revocation matches certificates issued without a `user_id` binding by the
//! account's username and email, which the tombstone overwrites.

use std::future::Future;

use uuid::Uuid;

use crate::error::AxiamResult;
use crate::models::user::User;
use crate::repository::{
    CertificateRepository, FederationLinkRepository, GroupRepository, OpaqueCredentialRepository,
    PasswordHistoryRepository, RoleRepository, ScimTokenRepository, WebauthnCredentialRepository,
};

/// The stores [`end_subject_credentials`] removes an account's credentials
/// from, and the three steps a caller may perform its own way.
///
/// Adding a credential store to AXIAM means adding it here, which every path
/// that removes an account must then provide.
pub trait SubjectCredentialStores: Send + Sync {
    /// The certificate store.
    type Certificates: CertificateRepository;
    /// WebAuthn passkeys and security keys.
    type Passkeys: WebauthnCredentialRepository;
    /// Links to external identity providers.
    type FederationLinks: FederationLinkRepository;
    /// Hashes of previous passwords.
    type PasswordHistory: PasswordHistoryRepository;
    /// Group memberships.
    type Groups: GroupRepository;
    /// Role assignments.
    type Roles: RoleRepository;
    /// OPAQUE registration records.
    type Opaque: OpaqueCredentialRepository;
    /// SCIM provisioning tokens.
    type ScimTokens: ScimTokenRepository;

    /// The certificate store.
    fn certificates(&self) -> &Self::Certificates;
    /// The passkey store.
    fn passkeys(&self) -> &Self::Passkeys;
    /// The federation-link store.
    fn federation_links(&self) -> &Self::FederationLinks;
    /// The password-history store.
    fn password_history(&self) -> &Self::PasswordHistory;
    /// The group store.
    fn groups(&self) -> &Self::Groups;
    /// The role store.
    fn roles(&self) -> &Self::Roles;
    /// The OPAQUE record store.
    fn opaque_records(&self) -> &Self::Opaque;
    /// The SCIM token store.
    fn scim_tokens(&self) -> &Self::ScimTokens;

    /// Revoke every session and refresh token of the account.
    fn revoke_sessions(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Revoke the account's still-active `User` certificates, by binding and,
    /// for a certificate issued without one, by the account's names (#533),
    /// and return how many were revoked. A revoked certificate is on its
    /// issuer's revocation list.
    fn revoke_certificates(&self, account: &User) -> impl Future<Output = AxiamResult<u64>> + Send {
        async move {
            self.certificates()
                .revoke_user_certificates(
                    account.tenant_id,
                    account.id,
                    &account.username,
                    &account.email,
                    account.created_at,
                )
                .await
        }
    }

    /// Remove the account's direct role assignments (inherited ones have gone
    /// with its group memberships, which are removed first).
    fn remove_role_assignments(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async move {
            let assignments = self
                .roles()
                .get_user_role_assignments(tenant_id, user_id)
                .await?;
            for a in assignments {
                self.roles()
                    .unassign_from_user(tenant_id, user_id, a.role.id, a.resource_id)
                    .await?;
            }
            Ok(())
        }
    }
}

/// What [`end_subject_credentials`] did that its caller reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EndedCredentials {
    /// How many `User` certificates were revoked.
    pub certificates_revoked: u64,
}

/// End every credential of `account`, in this order:
///
/// 1. sessions and refresh tokens;
/// 2. federation links;
/// 3. passkeys and security keys;
/// 4. password history;
/// 5. the OPAQUE registration record;
/// 6. SCIM provisioning tokens;
/// 7. group memberships, then the remaining role assignments;
/// 8. `User` certificates, revoked while the account's names are still on
///    the row.
///
/// Fail-closed: the first error is returned and the caller must leave the
/// account as it is (it is retried). Idempotent.
///
/// # Errors
///
/// The error of the first step that failed.
pub async fn end_subject_credentials<S>(stores: &S, account: &User) -> AxiamResult<EndedCredentials>
where
    S: SubjectCredentialStores + ?Sized,
{
    let (tenant_id, user_id) = (account.tenant_id, account.id);

    stores.revoke_sessions(tenant_id, user_id).await?;

    for link in stores
        .federation_links()
        .get_by_user_id(tenant_id, user_id)
        .await?
    {
        stores.federation_links().delete(tenant_id, link.id).await?;
    }
    stores.passkeys().delete_by_user(tenant_id, user_id).await?;
    // `keep_count = 0` prunes the whole chain.
    stores
        .password_history()
        .prune(tenant_id, user_id, 0)
        .await?;
    stores
        .opaque_records()
        .delete_for_user(tenant_id, user_id)
        .await?;
    stores
        .scim_tokens()
        .delete_for_user(tenant_id, user_id)
        .await?;

    for group in stores.groups().get_user_groups(tenant_id, user_id).await? {
        stores
            .groups()
            .remove_member(tenant_id, user_id, group.id)
            .await?;
    }
    stores.remove_role_assignments(tenant_id, user_id).await?;

    let certificates_revoked = stores.revoke_certificates(account).await?;
    Ok(EndedCredentials {
        certificates_revoked,
    })
}
