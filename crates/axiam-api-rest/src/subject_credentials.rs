//! The REST surface's stores for [`axiam_core::subject_credentials`] (SB-14).
//!
//! The administrator's `DELETE /api/v1/users/{id}` and SCIM's
//! `DELETE /scim/v2/Users/{id}` both end an account's credentials through
//! [`end_account_credentials`], over the stores held in [`AppState`]; the
//! Art. 17 purge in `axiam-server` supplies its own.

use axiam_core::error::AxiamResult;
use axiam_core::models::user::User;
use axiam_core::subject_credentials::{
    EndedCredentials, SubjectCredentialStores, end_subject_credentials,
};
use axiam_db::repository::{
    SurrealCertificateRepository, SurrealFederationLinkRepository, SurrealGroupRepository,
    SurrealOpaqueCredentialRepository, SurrealPasswordHistoryRepository, SurrealRoleRepository,
    SurrealScimTokenRepository, SurrealWebauthnCredentialRepository,
};
use surrealdb::Connection;
use uuid::Uuid;

use crate::state::AppState;

impl<C: Connection + Clone> SubjectCredentialStores for AppState<C> {
    type Certificates = SurrealCertificateRepository<C>;
    type Passkeys = SurrealWebauthnCredentialRepository<C>;
    type FederationLinks = SurrealFederationLinkRepository<C>;
    type PasswordHistory = SurrealPasswordHistoryRepository<C>;
    type Groups = SurrealGroupRepository<C>;
    type Roles = SurrealRoleRepository<C>;
    type Opaque = SurrealOpaqueCredentialRepository<C>;
    type ScimTokens = SurrealScimTokenRepository<C>;

    fn certificates(&self) -> &Self::Certificates {
        &self.pki.cert_repo
    }
    fn passkeys(&self) -> &Self::Passkeys {
        &self.webauthn.webauthn_credential_repo
    }
    fn federation_links(&self) -> &Self::FederationLinks {
        &self.federation.federation_link_repo
    }
    fn password_history(&self) -> &Self::PasswordHistory {
        &self.password_history_repo
    }
    fn groups(&self) -> &Self::Groups {
        &self.group_repo
    }
    fn roles(&self) -> &Self::Roles {
        &self.role_repo
    }
    fn opaque_records(&self) -> &Self::Opaque {
        &self.opaque_credential_repo
    }
    fn scim_tokens(&self) -> &Self::ScimTokens {
        &self.scim_token_repo
    }

    /// Session-flow and OAuth2 refresh tokens alike.
    async fn revoke_sessions(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        self.auth_service
            .revoke_all_sessions(tenant_id, user_id)
            .await
    }
}

/// End every credential of `account` (SB-14), before its row is tombstoned.
///
/// Fail-closed: on an error the caller must not tombstone the account. See
/// [`end_subject_credentials`] for the steps.
///
/// # Errors
///
/// The error of the first step that failed.
pub async fn end_account_credentials<C: Connection + Clone>(
    state: &AppState<C>,
    account: &User,
) -> AxiamResult<EndedCredentials> {
    end_subject_credentials(state, account).await
}

/// R101W1-09 (b): an issuance bound to the account that read it alive before
/// the tombstone may have stored its certificate after
/// [`end_account_credentials`] revoked the others. Once more, after the
/// tombstone, by the binding and `metadata.user_id` only (the names are gone).
/// Best effort, logged: the account is deleted either way, and the window this
/// closes is one request wide. Returns how many were revoked.
pub async fn revoke_late_certificates<C: Connection + Clone>(
    state: &AppState<C>,
    account: &User,
) -> u64 {
    use axiam_core::repository::CertificateRepository as _;
    match state
        .pki
        .cert_repo
        .revoke_user_certificates(account.tenant_id, account.id, "", "", account.created_at)
        .await
    {
        Ok(late) => late,
        Err(error) => {
            tracing::error!(
                tenant_id = %account.tenant_id,
                user_id = %account.id,
                %error,
                "a certificate issued while the account was being deleted could not be \
                 revoked; revoke the account's certificates by id"
            );
            0
        }
    }
}

/// One `user.certificates_revoked` audit row for the certificates an account's
/// removal revoked (#533), with the count; written only when something was
/// revoked. A failed write is logged.
pub async fn audit_certificates_revoked<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    actor_id: Uuid,
    ip_address: Option<String>,
    user_id: Uuid,
    certificates_revoked: u64,
    cause: &str,
) {
    use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
    use axiam_core::repository::AuditLogRepository as _;
    if certificates_revoked == 0 {
        return;
    }
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id,
            actor_type: ActorType::User,
            action: crate::handlers::users::AUDIT_USER_CERTIFICATES_REVOKED.to_string(),
            resource_id: Some(user_id),
            outcome: AuditOutcome::Success,
            ip_address,
            metadata: Some(serde_json::json!({
                "user_id": user_id,
                "certificates_revoked": certificates_revoked,
                "cause": cause,
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            %tenant_id,
            %user_id,
            %error,
            "the certificates an account's removal revoked could not be audited"
        );
    }
}
