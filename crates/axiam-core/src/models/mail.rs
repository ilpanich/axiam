//! Outbound mail message types for async delivery (D-14).
//!
//! These types are defined in `axiam-core` so that both `axiam-audit`
//! (which cannot depend on `axiam-amqp` due to the circular-dep constraint)
//! and `axiam-api-rest` can build outbound mail messages without coupling to
//! the AMQP infrastructure layer.  `axiam-amqp` re-exports these types and
//! provides the concrete AMQP publishing implementation.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Mail type variants for async outbound delivery (D-14).
///
/// `PartialEq` because the consumer branches on the variant: notification mail
/// addresses a rule's recipient list rather than a user record, so it is exempt
/// from SEC-055 recipient re-resolution (see `axiam-amqp`'s mail consumer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailType {
    PasswordReset,
    EmailVerification,
    Notification,
    DeletionCancel,
    ExportReady,
    /// A CIBA backchannel authentication request is waiting for its user
    /// (G-7, T23.7.2). Carries the client's name, its `binding_message` and a
    /// link to the approval page — never the `auth_req_id` or any token.
    CibaApproval,
    /// The account's email address was changed (O-7). Sent to the address the
    /// account had BEFORE the change, with a single-use link that locks the
    /// account if its owner did not make the change.
    ///
    /// The one type besides `Notification` whose recipient is not the user
    /// record's current address: by the time it is delivered the record holds
    /// the NEW address. See the mail consumer's SEC-055 exception.
    EmailChangeNotice,
    /// A federation provider identity was linked to the account (U-2b). Sent
    /// to the account's own address after every new link, so a link the owner
    /// did not make is noticed. Carries the provider's display name only.
    FederationLinked,
    /// An administrator invited the user to link a federation provider to
    /// their account (U-2b). The link leads, after sign-in, into the
    /// self-service link flow for that provider; it grants nothing by itself.
    FederationLinkInvitation,
    /// A federation provider identity was unlinked from the account by its
    /// owner (U-bundle review L3). Sent to the account's own address, so an
    /// unlink the owner did not make is noticed. Carries the provider's
    /// display name only.
    FederationUnlinked,
    /// The password of an existing account was changed (PWD-NOTICE). Sent to
    /// the account's own address after every change, so one its owner did not
    /// make is noticed. Carries when and how it was changed and the display
    /// names of the linked providers; no password, token, link or IP address.
    PasswordChanged,
    /// A second factor of the account was added or removed, or all of them
    /// were reset (TA-30). Sent to the account's own address after every
    /// change, so one its owner did not make is noticed. Carries what was
    /// changed, when and by whom; no code, token, link or IP address.
    SignInFactorChanged,
}

impl MailType {
    /// Every mail type the system publishes.
    ///
    /// Exists so a test can walk all of them: each variant reaches a different
    /// built-in template, and a template placeholder that no publisher supplies
    /// renders as a literal `{{…}}` in somebody's inbox. A test that listed the
    /// variants itself would go quiet the moment a sixth one was added — which
    /// is precisely when it needs to speak.
    pub const ALL: &[Self] = &[
        Self::PasswordReset,
        Self::EmailVerification,
        Self::Notification,
        Self::DeletionCancel,
        Self::ExportReady,
        Self::CibaApproval,
        Self::EmailChangeNotice,
        Self::FederationLinked,
        Self::FederationLinkInvitation,
        Self::FederationUnlinked,
        Self::PasswordChanged,
        Self::SignInFactorChanged,
    ];
}

/// Outbound mail message published to `axiam.mail.outbound` (D-14).
///
/// All fields except `to_address` are safe to include in audit metadata.
/// `to_address` is present for delivery only — **MUST NOT** be logged in
/// audit events (D-16).  Consumers MUST exclude it from any audit records
/// they produce.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundMailMessage {
    pub mail_type: MailType,
    pub tenant_id: Uuid,
    pub org_id: Uuid,
    pub user_id: Uuid,
    /// Delivery address — present for SMTP delivery only.
    /// **MUST NOT** appear in audit log metadata (D-16).
    pub to_address: String,
    pub template_context: serde_json::Value,
    pub attempt_count: u32,
    pub enqueued_at: DateTime<Utc>,
}
