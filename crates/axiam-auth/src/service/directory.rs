//! The directory half of [`AuthService`]: just-in-time provisioning and the
//! administrator's act of linking an existing account (G-3, T23.3.3).
//!
//! A child module of `service` so it can reach the service's private fields
//! without widening them.
//!
//! # The rule both halves serve (D-28)
//!
//! **A directory never takes over a local account.** Provisioning only ever
//! *creates*, and only for a login name that matches nothing local; an entry
//! that would collide with an existing account's username or email — compared
//! ignoring case, in both columns — is refused with the ordinary
//! invalid-credentials failure and an audit row. Turning an existing account
//! into a directory account is [`AuthService::link_local_account_to_directory`],
//! an explicit act that resolves the entry through the directory, refuses one
//! already linked elsewhere, and retires every credential the account held that
//! the directory does not decide.

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::directory::{
    DirectoryAuditSink, DirectoryAuthError, DirectoryFuture, DirectoryIdentity,
    same_directory_entry,
};
// The cleaning rules are shared with the sync job (T23.3.5), so they live in
// `axiam-core` and this module only applies them.
use axiam_core::models::directory_profile::{
    MAX_EMAIL_CHARS, MAX_NAME_CHARS, clean_display_name, clean_identifier, plausible_email,
};
use axiam_core::models::user::{CreateDirectoryAccount, User, UserStatus};
use axiam_core::repository::{
    AuditLogRepository, CertificateRepository, FederationLinkRepository, RefreshTokenRepository,
    SessionRepository, UserRepository, WebauthnCredentialRepository,
};
use uuid::Uuid;

use super::{AuthService, LoginInput, LoginPostAuthExtra, LoginResult, login_post_auth_verdict};
use crate::error::AuthError;
use crate::new_account::user_pre_create;

/// Audit action: a directory account was created at first sign-in.
pub const AUDIT_JIT_PROVISIONED: &str = "directory.jit_provisioned";
/// Audit action: a first sign-in the directory vouched for was refused —
/// because the entry collides with a local account, because it lacks what a
/// local account needs, or because a reactor refused the account (PC-1).
/// `metadata.reason` says which.
pub const AUDIT_JIT_REFUSED: &str = "directory.jit_refused";
/// Audit action: an administrator linked an existing account to its directory
/// entry.
pub const AUDIT_ACCOUNT_LINKED: &str = "directory.account_linked";
/// Audit action (T23.3.4): applying the directory group mapping changed a
/// user's memberships. Identifiers and counts only: the AXIAM groups added and
/// removed, and how many directory groups were resolved and mapped.
pub const AUDIT_GROUPS_MAPPED: &str = axiam_core::models::directory_sync::AUDIT_GROUPS_MAPPED;
/// Audit action (TA-03): memberships the directory backs that a reactor refused.
pub const AUDIT_GROUPS_REFUSED: &str = axiam_core::models::directory_sync::AUDIT_GROUPS_REFUSED;
/// Audit action (T23.3.4): a sign-in the directory vouched for was refused
/// because the group mapping could not be applied — the directory could not be
/// asked, or the user is in more groups than the cap allows. Nothing was
/// changed.
pub const AUDIT_GROUP_MAPPING_REFUSED: &str = "directory.group_mapping_refused";

/// The [`DirectoryAuditSink`] that appends to an [`AuditLogRepository`].
///
/// Lives here, not in `axiam-core`, because it logs a failed write and core has
/// no logging. It never fails its caller: the directory path has already done,
/// or refused, what the row describes.
pub struct RepositoryDirectoryAuditSink<A>(pub A);

impl<A: AuditLogRepository> DirectoryAuditSink for RepositoryDirectoryAuditSink<A> {
    fn record<'a>(&'a self, entry: CreateAuditLogEntry) -> DirectoryFuture<'a, ()> {
        Box::pin(async move {
            let tenant_id = entry.tenant_id;
            if let Err(error) = self.0.append(entry).await {
                tracing::error!(
                    target: "axiam::directory",
                    %tenant_id,
                    %error,
                    "a directory audit row could not be written"
                );
            }
        })
    }
}

/// What linking did, for the caller's response and the audit row.
#[derive(Debug, Clone)]
pub struct DirectoryLinkOutcome {
    /// The account after linking.
    pub user: User,
    /// WebAuthn credentials (passkeys, security keys) deleted.
    pub webauthn_credentials_deleted: u64,
    /// Federation links (an upstream OIDC or SAML identity bound to the
    /// account) deleted (F4 P23W3-01).
    pub federation_links_deleted: u64,
    /// `User`-type certificates revoked.
    pub certificates_revoked: u64,
    /// `true` when the account was already linked to this very entry and the
    /// call only re-ran the revocations (the retry of an interrupted link).
    pub was_already_linked: bool,
}

/// The values a directory entry contributes to a new account, cleaned.
///
/// The directory is another party's system: whoever administers it chooses
/// every attribute, so a value is bounded, stripped of control and
/// bidirectional-override characters, and refused when it cannot be made into
/// what a local account holds, before it is stored or shown to anyone.
#[derive(Debug, PartialEq, Eq)]
struct JitProfile {
    username: String,
    email: String,
    display_name: Option<String>,
}

impl JitProfile {
    /// `None` when the entry cannot become an account: no usable e-mail
    /// address (a local account must have one) or no usable name.
    fn from_identity(identity: &DirectoryIdentity, typed_login: &str) -> Option<Self> {
        // The login name the entry answered to stands in when the mapped
        // username attribute is absent: the filter matched this entry by it.
        let username = identity
            .username
            .as_deref()
            .and_then(|raw| clean_identifier(raw, MAX_NAME_CHARS))
            .or_else(|| clean_identifier(typed_login, MAX_NAME_CHARS))?;
        let email = identity
            .email
            .as_deref()
            .and_then(|raw| clean_identifier(raw, MAX_EMAIL_CHARS))
            .filter(|email| plausible_email(email))?;
        let display_name = identity
            .display_name
            .as_deref()
            .and_then(clean_display_name);
        Some(Self {
            username,
            email,
            display_name,
        })
    }
}

impl<
    U: UserRepository,
    S: SessionRepository,
    F: FederationLinkRepository,
    T: RefreshTokenRepository,
> AuthService<U, S, F, T>
{
    /// The just-in-time provisioning seam, called by
    /// [`Self::login_unknown_user`] with an entry the directory has just
    /// vouched for (a bind as that entry succeeded).
    ///
    /// Every refusal is the unknown-user answer, [`AuthError::InvalidCredentials`];
    /// the dummy verify has already run beside the bind, so nothing here
    /// changes what the caller sees or, beyond the work itself, how long.
    pub(super) async fn provision_directory_account(
        &self,
        input: &LoginInput,
        identity: DirectoryIdentity,
    ) -> AxiamResult<LoginResult> {
        let tenant_id = input.tenant_id;
        // QR3-1 (SA-13, N16): a suspended tenant admits no writes from its
        // principals. The directory has just vouched for the password, so the
        // refusal reveals nothing a wrong password would not; made here, it
        // comes before the account is created, its groups mapped, a
        // reactor called or any audit row written.
        self.admit_tenant(tenant_id).await?;
        let Some(profile) = JitProfile::from_identity(&identity, &input.username_or_email) else {
            tracing::warn!(
                target: "axiam::directory",
                %tenant_id,
                "just-in-time provisioning refused: the directory entry has no usable \
                 username and e-mail address"
            );
            self.audit_directory(
                input,
                AUDIT_JIT_REFUSED,
                Uuid::nil(),
                serde_json::json!({
                    "reason": "unusable_attributes",
                    "directory_external_id": identity.external_id,
                }),
                AuditOutcome::Denied,
            )
            .await;
            return Err(AuthError::InvalidCredentials.into());
        };

        // D-28: a directory never takes over a local account. The names
        // compared are the entry's username, its address and what was typed,
        // against both columns of every account, ignoring case.
        let names = vec![
            profile.username.clone(),
            profile.email.clone(),
            input.username_or_email.clone(),
        ];
        if let Some(collision) = self
            .user_repo
            .find_identity_collision(tenant_id, &names)
            .await?
        {
            tracing::warn!(
                target: "axiam::directory",
                %tenant_id,
                existing_user_id = %collision.user_id,
                attribute = collision.attribute.as_str(),
                "just-in-time provisioning refused: the directory entry collides with a \
                 local account"
            );
            self.audit_directory(
                input,
                AUDIT_JIT_REFUSED,
                collision.user_id,
                serde_json::json!({
                    "reason": "collision",
                    "attribute": collision.attribute.as_str(),
                    "existing_user_id": collision.user_id.to_string(),
                    "directory_external_id": identity.external_id,
                }),
                AuditOutcome::Denied,
            )
            .await;
            return Err(AuthError::InvalidCredentials.into());
        }

        let mut metadata = match &profile.display_name {
            Some(name) => serde_json::json!({ "oidc": { "name": name } }),
            None => serde_json::json!({}),
        };
        let user_id = axiam_core::id::new_id();
        let requires_mfa = match self
            .ask_before_directory_account(input, user_id, &profile, &mut metadata)
            .await
        {
            Ok(requires_mfa) => requires_mfa,
            Err(refusal) => {
                self.audit_directory(
                    input,
                    AUDIT_JIT_REFUSED,
                    Uuid::nil(),
                    serde_json::json!({
                        "reason": "reactor",
                        "directory_external_id": identity.external_id,
                    }),
                    AuditOutcome::Denied,
                )
                .await;
                return Err(refusal);
            }
        };
        let created = match self
            .user_repo
            .create_directory_account(CreateDirectoryAccount {
                id: user_id,
                tenant_id,
                username: profile.username.clone(),
                email: profile.email.clone(),
                external_id: identity.external_id.clone(),
                metadata,
            })
            .await
        {
            Ok(user) => {
                self.audit_directory_as(
                    input,
                    AUDIT_JIT_PROVISIONED,
                    ActorType::User,
                    user.id,
                    user.id,
                    serde_json::json!({
                        "source": "directory",
                        "directory_external_id": identity.external_id,
                    }),
                    AuditOutcome::Success,
                )
                .await;
                user
            }
            // The datastore refused: the username, the address or the entry is
            // taken. Either another first login for this same entry won a race
            // a moment ago — then its account is this login's account — or
            // something else holds the name, which is a collision after all.
            Err(AxiamError::AlreadyExists { .. }) => {
                match self
                    .user_repo
                    .get_by_username(tenant_id, &profile.username)
                    .await
                {
                    Ok(winner)
                        if winner
                            .directory_external_id
                            .as_deref()
                            .is_some_and(|marker| {
                                same_directory_entry(marker, &identity.external_id)
                            }) =>
                    {
                        winner
                    }
                    Ok(_) | Err(AxiamError::NotFound { .. }) => {
                        tracing::warn!(
                            target: "axiam::directory",
                            %tenant_id,
                            "just-in-time provisioning refused: the name, the address or the \
                             entry is already held by another account"
                        );
                        self.audit_directory(
                            input,
                            AUDIT_JIT_REFUSED,
                            Uuid::nil(),
                            serde_json::json!({
                                "reason": "collision",
                                "attribute": "unique_constraint",
                                "directory_external_id": identity.external_id,
                            }),
                            AuditOutcome::Denied,
                        )
                        .await;
                        return Err(AuthError::InvalidCredentials.into());
                    }
                    Err(other) => return Err(other),
                }
            }
            Err(other) => return Err(other),
        };

        // F4 P23W3-05: the account's standing before its memberships. In the
        // lost-race branch above `created` is another login's account, which
        // may since have been deactivated (the sync job) or suspended; such an
        // account is refused here — the same answer `complete_authenticated_login`
        // gives — before the mapping could re-add directory memberships to it.
        if self
            .check_user_status(created.tenant_id, &created.status, created.created_at)
            .await
            .is_err()
        {
            // U-5: the generic answer, with the real status recorded.
            return Err(self
                .refuse_account_status(
                    &created,
                    "directory",
                    input.ip_address.as_deref(),
                    AuthError::InvalidCredentials,
                )
                .await);
        }

        // T23.3.4: the new account holds no membership yet, so a lookup that
        // fails here leaves it granting nothing; the sign-in is refused and the
        // next one maps the groups.
        self.apply_directory_group_mapping(input, &created, &identity.dn)
            .await?;

        // The verdict was about the account just created. The winner of a lost
        // race is another account, and is judged itself.
        let judged = (created.id == user_id).then_some(requires_mfa);
        self.complete_judged_login_on(
            "directory",
            created,
            tenant_id,
            input.org_id,
            input.ip_address.clone(),
            input.user_agent.clone(),
            input.mfa_policy.clone(),
            judged,
        )
        .await
    }

    /// Ask `user.pre_create` and `login.post_auth` about the account a first
    /// directory sign-in is about to create, before anything is written (PC-1).
    ///
    /// Answers whether a reactor demanded a second factor, which this path can
    /// honour once the account exists. A mutation of the metadata is applied.
    /// One of the username or the address is refused: the directory owns them,
    /// the next sync would write them back, and the collision check has already
    /// judged these.
    async fn ask_before_directory_account(
        &self,
        input: &LoginInput,
        user_id: Uuid,
        profile: &JitProfile,
        metadata: &mut serde_json::Value,
    ) -> AxiamResult<bool> {
        let (mut username, mut email) = (profile.username.clone(), profile.email.clone());
        let mut proposed = Some(std::mem::take(metadata));
        user_pre_create(
            &self.reactor_gate,
            input.tenant_id,
            &mut username,
            &mut email,
            &mut proposed,
        )
        .await
        .map_err(AuthError::from)?;
        *metadata = proposed.unwrap_or_default();
        if username != profile.username || email != profile.email {
            tracing::warn!(
                target: "axiam::reactor",
                tenant_id = %input.tenant_id,
                "a reactor changed the username or the address of a directory account on \
                 user.pre_create, which the directory owns — refusing the sign-in"
            );
            return Err(AuthError::ReactorDenied {
                reason: "reactor changed an attribute the directory owns".into(),
            }
            .into());
        }
        login_post_auth_verdict(
            &self.reactor_gate,
            input.tenant_id,
            input.org_id,
            user_id,
            &username,
            false,
            input.ip_address.as_deref(),
            input.user_agent.as_deref(),
            &LoginPostAuthExtra::default(),
        )
        .await
    }

    /// Apply the tenant's directory group mapping for `user`, whose directory
    /// entry is `user_dn` (G-3, T23.3.4, D-30).
    ///
    /// Called on every successful directory sign-in, after the directory has
    /// vouched for the password and before the session (or an MFA challenge) is
    /// issued. **Fail closed:** when the mapping cannot be applied — the
    /// directory cannot be asked, the cap is hit, a write fails — the answer is
    /// the ordinary invalid-credentials failure, **not counted** against the
    /// account (the user did nothing wrong), with an audit row; memberships the
    /// directory may have revoked are never kept by letting the sign-in through.
    ///
    /// A membership a reactor refuses is left out and audited
    /// (`directory.groups_refused`); the sign-in goes on without it (TA-03).
    ///
    /// A changed membership set is audited (`directory.groups_mapped`) with
    /// identifiers and counts only; an unchanged one writes nothing, so a
    /// sign-in that maps nothing new leaves no row.
    pub(super) async fn apply_directory_group_mapping(
        &self,
        input: &LoginInput,
        user: &User,
        user_dn: &str,
    ) -> AxiamResult<()> {
        let Some(mapper) = &self.directory_group_mapper else {
            return Ok(());
        };
        match mapper
            .apply_for_user(input.tenant_id, user.id, user_dn)
            .await
        {
            Ok(outcome) => {
                if outcome.changed() {
                    self.audit_directory(
                        input,
                        AUDIT_GROUPS_MAPPED,
                        user.id,
                        serde_json::json!({
                            "source": "directory",
                            "groups_added": outcome.added,
                            "groups_removed": outcome.removed,
                            "added_count": outcome.added.len(),
                            "removed_count": outcome.removed.len(),
                            "manual_memberships_left": outcome.left_manual.len(),
                            "directory_groups_resolved": outcome.directory_groups_resolved,
                            "directory_groups_mapped": outcome.directory_groups_mapped,
                        }),
                        AuditOutcome::Success,
                    )
                    .await;
                }
                if !outcome.refused.is_empty() {
                    self.audit_directory(
                        input,
                        AUDIT_GROUPS_REFUSED,
                        user.id,
                        serde_json::json!({
                            "source": "directory",
                            "groups_refused": outcome.refused,
                        }),
                        AuditOutcome::Denied,
                    )
                    .await;
                }
                Ok(())
            }
            Err(error) => {
                tracing::warn!(
                    target: "axiam::directory",
                    tenant_id = %input.tenant_id,
                    user_id = %user.id,
                    outcome = ?error,
                    "directory sign-in refused: the group mapping could not be applied"
                );
                self.audit_directory(
                    input,
                    AUDIT_GROUP_MAPPING_REFUSED,
                    user.id,
                    serde_json::json!({
                        "reason": "mapping_not_applied",
                        "outcome": format!("{error:?}"),
                    }),
                    AuditOutcome::Failure,
                )
                .await;
                Err(AuthError::InvalidCredentials.into())
            }
        }
    }

    /// Link an **existing local account** to the directory entry it names
    /// (G-3, T23.3.3, D-28). An administrator's act: no route exists yet
    /// (T23.3.8 adds it) and nothing in the sign-in path calls it.
    ///
    /// * The entry is **resolved by the directory** — through the tenant's
    ///   configured filter with the account's username — never supplied by the
    ///   caller. None, or more than one, is `NotFound`.
    /// * An entry already linked to **another** account is refused
    ///   (`Conflict`): the marker is unique per tenant.
    /// * The account is marked ([`UserRepository::mark_directory_account`]:
    ///   marker set, local hash replaced with an unusable one, OPAQUE record
    ///   deleted), and then everything it holds that **authenticates without
    ///   the directory deciding** is retired: its WebAuthn credentials are
    ///   deleted, its federation links deleted (an upstream OIDC or SAML
    ///   identity signs in through the link without the directory deciding,
    ///   F4 P23W3-01), its `User`-type certificates revoked (those issued for
    ///   it, `certificate.user_id`; for a certificate without that binding,
    ///   the `metadata.user_id` / common-name convention, #533, the name match
    ///   limited to certificates issued since the account was created and to
    ///   names no other account holds, R101W1-01 — see
    ///   [`CertificateRepository::revoke_user_certificates`]), and every session
    ///   and OAuth2 refresh token revoked. TOTP is kept: it is a second factor
    ///   *behind* the directory password. Without it MFA is switched off, since
    ///   no second factor is left; a tenant that requires MFA asks for a new one
    ///   at the next sign-in (R-21).
    ///
    /// # One unit of work, by order rather than by transaction
    ///
    /// The revocations live behind four repositories, two of which keep a
    /// validation cache and publish revocations to a feed; a single SQL
    /// transaction across their tables would bypass both and leave revoked
    /// sessions valid until the cache expired. So the unit of work is an
    /// **order** that is safe to stop in and to retry: the mark comes first
    /// (from then on no local password can open a new session), the passkeys
    /// and certificates next, and the sessions and refresh tokens **last**, so
    /// that anything issued before the mark is swept by the final step. A
    /// failure partway returns the error (and writes a failure row); calling
    /// again with the account already linked to the same entry re-runs the
    /// revocations and nothing else.
    ///
    /// Audited (`directory.account_linked`) with counts and identifiers only.
    ///
    /// # Errors
    ///
    /// `NotFound` (no such account, or no single matching entry), `Conflict`
    /// (the entry or the account is linked elsewhere, or the tenant has no
    /// enabled directory), `Validation` (a deleted account) and
    /// `ServiceUnavailable` (no authenticator, or the directory cannot be
    /// reached or is misconfigured).
    #[allow(clippy::too_many_arguments)] // the five collaborators are the unit of work
    pub async fn link_local_account_to_directory<W, C>(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        actor_id: Uuid,
        ip_address: Option<String>,
        webauthn_repo: &W,
        certificate_repo: &C,
    ) -> AxiamResult<DirectoryLinkOutcome>
    where
        W: WebauthnCredentialRepository,
        C: CertificateRepository,
    {
        let authenticator = self.directory_authenticator.clone().ok_or_else(|| {
            AxiamError::ServiceUnavailable("directory sign-in is not available".into())
        })?;
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;
        if user.status == UserStatus::Deleted {
            return Err(AxiamError::Validation {
                message: "a deleted account cannot be linked to a directory".into(),
            });
        }

        let identity = match authenticator.lookup_entry(tenant_id, &user.username).await {
            Ok(identity) => identity,
            Err(DirectoryAuthError::InvalidCredentials) => {
                return Err(AxiamError::NotFound {
                    entity: "directory entry".into(),
                    id: format!("the entry for login name {}", user.username),
                });
            }
            Err(DirectoryAuthError::NotConfigured) => {
                return Err(AxiamError::Conflict {
                    reason: "the tenant has no enabled directory".into(),
                });
            }
            Err(other) => {
                tracing::warn!(
                    target: "axiam::directory",
                    %tenant_id,
                    outcome = ?other,
                    "linking refused: the directory could not answer"
                );
                return Err(AxiamError::ServiceUnavailable(
                    "the directory could not be queried".into(),
                ));
            }
        };

        let was_already_linked = match user.directory_external_id.as_deref() {
            Some(marker) if same_directory_entry(marker, &identity.external_id) => true,
            Some(_) => {
                return Err(AxiamError::Conflict {
                    reason: "the account is already linked to a different directory entry".into(),
                });
            }
            None => false,
        };

        // 1. Mark. From here no local password opens a new session.
        let mut marked = if was_already_linked {
            user.clone()
        } else {
            match self
                .user_repo
                .mark_directory_account(tenant_id, user.id, &identity.external_id)
                .await
            {
                Ok(marked) => marked,
                Err(AxiamError::AlreadyExists { .. }) => {
                    return Err(AxiamError::Conflict {
                        reason: "that directory entry is already linked to another account".into(),
                    });
                }
                Err(other) => return Err(other),
            }
        };

        // 2-4. Retire what authenticates without the directory.
        let retired = self
            .retire_local_credentials(tenant_id, &marked, webauthn_repo, certificate_repo)
            .await;
        let (
            webauthn_credentials_deleted,
            federation_links_deleted,
            certificates_revoked,
            mfa_disabled,
        ) = match retired {
            Ok(counts) => counts,
            Err((stage, error)) => {
                tracing::error!(
                    target: "axiam::directory",
                    %tenant_id,
                    user_id = %marked.id,
                    stage,
                    %error,
                    "linking is incomplete: the account is marked but a revocation failed; \
                     repeat the call"
                );
                self.audit_directory_raw(
                    tenant_id,
                    ip_address,
                    AUDIT_ACCOUNT_LINKED,
                    ActorType::User,
                    actor_id,
                    marked.id,
                    serde_json::json!({
                        "stage": stage,
                        "directory_external_id": identity.external_id,
                        "marked": true,
                    }),
                    AuditOutcome::Failure,
                )
                .await;
                return Err(error);
            }
        };

        marked.mfa_enabled &= !mfa_disabled;

        self.audit_directory_raw(
            tenant_id,
            ip_address,
            AUDIT_ACCOUNT_LINKED,
            ActorType::User,
            actor_id,
            marked.id,
            serde_json::json!({
                "directory_external_id": identity.external_id,
                "webauthn_credentials_deleted": webauthn_credentials_deleted,
                "federation_links_deleted": federation_links_deleted,
                "certificates_revoked": certificates_revoked,
                "mfa_disabled": mfa_disabled,
                "sessions_and_refresh_tokens_revoked": true,
                "retry_of_interrupted_link": was_already_linked,
            }),
            AuditOutcome::Success,
        )
        .await;

        Ok(DirectoryLinkOutcome {
            user: marked,
            webauthn_credentials_deleted,
            federation_links_deleted,
            certificates_revoked,
            was_already_linked,
        })
    }

    /// Steps 2–4 of linking, in the order that matters: the credential kinds
    /// that outlive a session — passkeys, federation links, `User` certificates
    /// — then the sessions and refresh tokens last. The error names the stage
    /// that failed. Returns `(passkeys, federation links, certificates)`.
    async fn retire_local_credentials<W, C>(
        &self,
        tenant_id: Uuid,
        user: &User,
        webauthn_repo: &W,
        certificate_repo: &C,
    ) -> Result<(u64, u64, u64, bool), (&'static str, AxiamError)>
    where
        W: WebauthnCredentialRepository,
        C: CertificateRepository,
    {
        let passkeys = webauthn_repo
            .delete_by_user(tenant_id, user.id)
            .await
            .map_err(|error| ("webauthn_credentials", error))?;
        // R-21: MFA without a factor would refuse every later sign-in. Only
        // after the passkeys are gone, so a failure never leaves one unasked.
        let mfa_disabled = self
            .user_repo
            .disable_mfa_without_factor(tenant_id, user.id)
            .await
            .map_err(|error| ("mfa", error))?;
        // F4 P23W3-01: a federation link is a sign-in the directory never
        // sees, exactly as a passkey is. Federated provisioning never links by
        // name or address, so a deleted link is not re-made at the next
        // upstream sign-in: that sign-in would try to create a new account and
        // collide with this one.
        let links = self
            .federation_repo
            .get_by_user_id(tenant_id, user.id)
            .await
            .map_err(|error| ("federation_links", error))?;
        for link in &links {
            self.federation_repo
                .delete(tenant_id, link.id)
                .await
                .map_err(|error| ("federation_links", error))?;
        }
        // The account being linked already exists (linking marks it; it does
        // not create one), so `created_at` is the local account's and every
        // certificate issued to it is younger. The age bound and the
        // ambiguity rule (R101W1-01) hold here as for deletion: a certificate
        // older than the account, or under a name another account also
        // folds to, is no evidence of being this account's, and revoking a
        // namesake's is irreversible. An ambiguous one left active is the
        // administrator's to revoke by id.
        let certificates = certificate_repo
            .revoke_user_certificates(
                tenant_id,
                user.id,
                &user.username,
                &user.email,
                user.created_at,
            )
            .await
            .map_err(|error| ("user_certificates", error))?;
        self.revoke_all_sessions(tenant_id, user.id)
            .await
            .map_err(|error| ("sessions_and_refresh_tokens", error))?;
        Ok((passkeys, links.len() as u64, certificates, mfa_disabled))
    }

    /// One audit row, written through the injected sink, if there is one.
    async fn audit_directory(
        &self,
        input: &LoginInput,
        action: &str,
        resource_id: Uuid,
        metadata: serde_json::Value,
        outcome: AuditOutcome,
    ) {
        self.audit_directory_as(
            input,
            action,
            ActorType::System,
            Uuid::nil(),
            resource_id,
            metadata,
            outcome,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)] // an audit row is this wide
    async fn audit_directory_as(
        &self,
        input: &LoginInput,
        action: &str,
        actor_type: ActorType,
        actor_id: Uuid,
        resource_id: Uuid,
        metadata: serde_json::Value,
        outcome: AuditOutcome,
    ) {
        self.audit_directory_raw(
            input.tenant_id,
            input.ip_address.clone(),
            action,
            actor_type,
            actor_id,
            resource_id,
            metadata,
            outcome,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)] // an audit row is this wide
    async fn audit_directory_raw(
        &self,
        tenant_id: Uuid,
        ip_address: Option<String>,
        action: &str,
        actor_type: ActorType,
        actor_id: Uuid,
        resource_id: Uuid,
        metadata: serde_json::Value,
        outcome: AuditOutcome,
    ) {
        let Some(sink) = &self.directory_audit else {
            return;
        };
        sink.record(CreateAuditLogEntry {
            tenant_id,
            actor_id,
            actor_type,
            action: action.to_string(),
            resource_id: (!resource_id.is_nil()).then_some(resource_id),
            outcome,
            ip_address,
            metadata: Some(metadata),
            organization_id: None,
        })
        .await;
    }

    /// The directory half of [`Self::login_unknown_user`]: authenticate the
    /// typed name against the tenant's directory for provisioning, beside the
    /// equalising dummy verify. `None` is "answer as an unknown user"; `Some`
    /// is an entry the directory vouched for.
    pub(super) async fn authenticate_unknown_name_against_directory(
        &self,
        input: &LoginInput,
    ) -> AxiamResult<Option<DirectoryIdentity>> {
        let authenticator = match &self.directory_authenticator {
            Some(authenticator)
                if !input.password.is_empty()
                    && input.username_or_email.len() <= axiam_core::limits::LOGIN_NAME_MAX_LEN =>
            {
                std::sync::Arc::clone(authenticator)
            }
            _ => {
                // Nothing to ask, or nobody to ask: the plain unknown-user cost.
                // A name no directory is asked about (F-13) leaves no state.
                self.equalising_dummy_verify().await?;
                return Ok(None);
            }
        };
        // F4 P23W3-02 (T-332): a name that has failed the tenant's threshold
        // is answered as an unknown user without asking the directory — the
        // brake an account's own counter is for a name that has one.
        if self.unknown_name_lockout.is_locked(
            input.tenant_id,
            &input.username_or_email,
            std::time::Instant::now(),
        ) {
            tracing::info!(
                target: "axiam::directory",
                tenant_id = %input.tenant_id,
                "unknown login name refused without asking the directory: too many failures"
            );
            self.equalising_dummy_verify().await?;
            return Ok(None);
        }
        // N23 (a): this path is reached because the exact username/email
        // lookup found nothing — `ALICE` and ` alice` both land here although
        // the account `alice` exists and may be locked (T-302: a locked
        // account is never bound against the directory, and the directory
        // resolves these spellings to that very entry). Ask, with the
        // case-folded probe the D-28 collision check uses, whether the typed
        // name is an existing account's name, and honour that account's lock
        // before any bind. Only the lockout decision uses the folded match:
        // how an account is displayed or matched for a successful login is
        // unchanged. A probe that fails is a database error, propagated as
        // such rather than read as "no account".
        //
        // Wave-3 review L4: the account found here is kept, so that a bind the
        // directory refuses is charged to its own counter below, as a refusal
        // of the exact spelling is.
        let mut spelled_account = None;
        if let Some(collision) = self
            .user_repo
            .find_identity_collision(
                input.tenant_id,
                std::slice::from_ref(&input.username_or_email),
            )
            .await?
        {
            let holder = self
                .user_repo
                .get_by_id(input.tenant_id, collision.user_id)
                .await?;
            if crate::lockout::is_locked_out(&holder) {
                tracing::info!(
                    target: "axiam::directory",
                    tenant_id = %input.tenant_id,
                    "login name spells a locked account: refused without asking the directory"
                );
                self.equalising_dummy_verify().await?;
                return Ok(None);
            }
            spelled_account = Some(holder);
        }
        // The same shape `login_directory_account` uses: a hash permit first,
        // so saturation answers `503` exactly where every other branch does and
        // before the directory is contacted, then the dummy verify and the
        // directory call side by side. A tenant with no directory (or without
        // `jit_provisioning`) is answered by the gate before any socket opens,
        // so for it the whole call costs one verify, as it always has.
        let verify = self.start_dummy_verify().await?;
        let (_, outcome) = tokio::join!(
            verify,
            authenticator.authenticate_for_provisioning(
                input.tenant_id,
                &input.username_or_email,
                &input.password,
            ),
        );
        match outcome {
            Ok(identity) => {
                self.unknown_name_lockout
                    .clear(input.tenant_id, &input.username_or_email);
                Ok(Some(identity))
            }
            Err(DirectoryAuthError::NotConfigured) => {
                tracing::debug!(
                    target: "axiam::directory",
                    tenant_id = %input.tenant_id,
                    "unknown login name: no directory provisioning for this tenant"
                );
                Ok(None)
            }
            Err(other) => {
                tracing::info!(
                    target: "axiam::directory",
                    tenant_id = %input.tenant_id,
                    outcome = ?other,
                    "unknown login name refused by the directory"
                );
                // Only a failure the directory decided counts — a wrong
                // password or no such entry; an unusable directory counts
                // against nobody, as for accounts (T-302).
                if other == DirectoryAuthError::InvalidCredentials {
                    let fallback;
                    let policy = match input.lockout_policy.as_ref() {
                        Some(policy) => policy,
                        None => {
                            fallback = crate::lockout::policy_from_config(&self.config);
                            &fallback
                        }
                    };
                    self.unknown_name_lockout.record_failure(
                        input.tenant_id,
                        &input.username_or_email,
                        policy,
                        std::time::Instant::now(),
                    );
                    // Wave-3 review L4: a variant spelling (`BOB`, ` bob`) of an
                    // existing, unlocked account is a guess against that
                    // account, so it is charged to the account's own counter
                    // under the tenant policy, exactly as the exact spelling
                    // is — otherwise every spelling would be a fresh budget of
                    // guesses. The per-name key above is charged as well.
                    if let Some(account) = spelled_account.as_ref() {
                        crate::lockout::record_failed_login(
                            &self.user_repo,
                            policy,
                            input.tenant_id,
                            account,
                        )
                        .await?;
                    }
                }
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(
        username: Option<&str>,
        email: Option<&str>,
        name: Option<&str>,
    ) -> DirectoryIdentity {
        DirectoryIdentity {
            external_id: "6f9619ff-8b86-d011-b42d-00c04fc964ff".into(),
            dn: "uid=a,dc=example,dc=com".into(),
            username: username.map(str::to_string),
            email: email.map(str::to_string),
            display_name: name.map(str::to_string),
        }
    }

    #[test]
    fn a_complete_entry_becomes_a_profile() {
        let profile = JitProfile::from_identity(
            &identity(
                Some(" alice "),
                Some("alice@example.com"),
                Some("Alice  Example"),
            ),
            "typed",
        )
        .unwrap();
        assert_eq!(profile.username, "alice");
        assert_eq!(profile.email, "alice@example.com");
        assert_eq!(profile.display_name.as_deref(), Some("Alice Example"));
    }

    #[test]
    fn the_typed_name_stands_in_for_a_missing_username_attribute() {
        let profile =
            JitProfile::from_identity(&identity(None, Some("a@example.com"), None), "typed")
                .unwrap();
        assert_eq!(profile.username, "typed");
        assert!(profile.display_name.is_none());
    }

    #[test]
    fn an_entry_without_a_usable_address_cannot_become_an_account() {
        for email in [
            None,
            Some(""),
            Some("no-at-sign"),
            Some("a@nodot"),
            Some("@x.test"),
            Some("a@@x.test"),
            Some("a b@x.test"),
            Some("a@x.test\n"),
        ] {
            let outcome = JitProfile::from_identity(&identity(Some("alice"), email, None), "t");
            // A trailing newline is trimmed, so only the others are refused.
            if email == Some("a@x.test\n") {
                assert!(outcome.is_some());
            } else {
                assert!(
                    outcome.is_none(),
                    "an unusable address must refuse the entry"
                );
            }
        }
    }

    #[test]
    fn identifiers_with_control_or_whitespace_or_overrides_are_refused_not_repaired() {
        for bad in ["al ice", "al\tice", "al\u{0}ice", "al\u{202E}ice", ""] {
            assert!(clean_identifier(bad, 255).is_none());
        }
        assert!(clean_identifier(&"a".repeat(256), 255).is_none());
        assert!(clean_identifier(&"a".repeat(255), 255).is_some());
    }

    #[test]
    fn a_display_name_loses_overrides_and_controls_and_is_bounded() {
        assert_eq!(
            clean_display_name("Al\u{202E}ice\u{0}\n Example").as_deref(),
            Some("Alice Example")
        );
        assert!(clean_display_name("\u{202E}\u{0}  ").is_none());
        assert_eq!(
            clean_display_name(&"x".repeat(1000)).map(|n| n.chars().count()),
            Some(255)
        );
    }
}
