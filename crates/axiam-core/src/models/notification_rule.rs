//! Notification rule model for admin email notifications on critical events.
//!
//! Notification rules allow tenant administrators to configure which
//! events trigger email alerts and who receives them.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::account_lockout::{
    AUDIT_LOGIN_ACCOUNT_LOCKED_OUT, AUDIT_LOGIN_PASSWORD_DISABLED,
};

// -----------------------------------------------------------------------
// Notification event type enum
// -----------------------------------------------------------------------

/// The audit action of the row recorded when a password reset or change has
/// stored the new credential but revoking the account's sessions failed
/// (QR13-1, QR13-2). Unlike the request row, which records the 500 as a
/// `Failure`, this row records the credential change as a `Success`, so the
/// `password_changed` notification fires for it.
pub const PASSWORD_CHANGED_REVOCATION_FAILED_ACTION: &str =
    "auth.password_changed_revocation_failed";

/// The audit action every gRPC `ValidateCredentials` answer is recorded under:
/// `Success` for a valid credential, `Failure` for a refused one (a
/// `login_failure`), `Denied` for a caller refused before any lookup.
pub const CREDENTIALS_VALIDATED_ACTION: &str = "auth.credentials_validated";

/// The audit action of the row that says the audit log is not being signed
/// (TA-25). In a reserved namespace, so that only the server writes it.
pub const AUDIT_SIGNING_FAILED_ACTION: &str = "tenants.audit_signing_failed";

/// Events that can trigger an admin notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotificationEventType {
    // Security events
    LoginFailure,
    AccountLocked,
    MfaEnrollmentChanged,
    PasswordChanged,
    PasswordResetRequested,
    // Privilege events
    RoleAssigned,
    RoleUnassigned,
    PermissionGranted,
    PermissionRevoked,
    // Certificate events
    CertificateIssued,
    CertificateRevoked,
    CaCertificateRevoked,
    // User lifecycle events
    UserCreated,
    UserDeleted,
    UserUpdated,
    ServiceAccountCreated,
    ServiceAccountDeleted,
    // Provisioning events
    /// An outbound SCIM delivery was dead-lettered (G-6, D-58): a downstream
    /// refused it for good, or it ran out of attempts. Mapped from the
    /// dispatcher's `scim_push.delivery_failed` audit row.
    ScimDeliveryFailed,
    // Audit events
    /// The server has not been able to sign the audit log for some time
    /// (TA-25). Raised at most once a day.
    AuditSigningFailed,
}

impl NotificationEventType {
    /// All defined notification event types.
    pub const ALL: &[Self] = &[
        Self::LoginFailure,
        Self::AccountLocked,
        Self::MfaEnrollmentChanged,
        Self::PasswordChanged,
        Self::PasswordResetRequested,
        Self::RoleAssigned,
        Self::RoleUnassigned,
        Self::PermissionGranted,
        Self::PermissionRevoked,
        Self::CertificateIssued,
        Self::CertificateRevoked,
        Self::CaCertificateRevoked,
        Self::UserCreated,
        Self::UserDeleted,
        Self::UserUpdated,
        Self::ServiceAccountCreated,
        Self::ServiceAccountDeleted,
        Self::ScimDeliveryFailed,
        Self::AuditSigningFailed,
    ];

    /// Whether this event is raised by an AXIAM background process rather than
    /// by a caller: its audit row names no actor, and the notification mail
    /// must not describe the absence of one as "an unauthenticated caller".
    #[must_use]
    pub const fn is_system_event(self) -> bool {
        matches!(self, Self::ScimDeliveryFailed | Self::AuditSigningFailed)
    }

    /// String representation suitable for SurrealDB storage.
    pub fn to_db_string(self) -> String {
        self.to_string()
    }

    /// Map an audit action + outcome pair to notification event types.
    ///
    /// A single audit action may map to zero or more event types. For
    /// example, a login failure maps to `LoginFailure`, while a
    /// successful user creation maps to `UserCreated`.
    ///
    /// For a request, `action` is `"{method} {route pattern}"`, the pattern the
    /// router matched (`/api/v1/users/{user_id}`) and never the path the client
    /// sent: one route has many spellings (`%6cogin`, `urn:uuid:<id>`), and
    /// each must raise the same event (V-02). The other arms are the actions of
    /// rows that are not requests.
    ///
    /// # The routes must be the ones actually served
    ///
    /// A route that is merely *plausible* is not checked by the compiler;
    /// `notification_event_paths_match_served_routes` in `axiam-api-rest`'s
    /// tests is what checks it, and requires every sign-in and grant route to
    /// be here or on its list of exceptions.
    ///
    /// Events that a route cannot decide on its own are raised by the handler
    /// (`axiam_audit::raise_notification`): SCIM users and group membership,
    /// factors removed by an account lock or a directory link, and a refused
    /// sign-in answered by a redirect.
    pub fn from_audit_action(action: &str, outcome: &str) -> Vec<Self> {
        // Not requests.
        match (action, outcome) {
            // A locked account answers `401`, as a wrong password does.
            (AUDIT_LOGIN_ACCOUNT_LOCKED_OUT | AUDIT_LOGIN_PASSWORD_DISABLED, "Denied") => {
                return vec![Self::AccountLocked];
            }
            // QR13-1: the row a password reset or change writes when the
            // credential committed but the session revocation failed (the
            // request row of that response is a `Failure`).
            (PASSWORD_CHANGED_REVOCATION_FAILED_ACTION, "Success") => {
                return vec![Self::PasswordChanged];
            }
            // A password refused over gRPC, as one refused at a REST sign-in.
            (CREDENTIALS_VALIDATED_ACTION, "Failure") => return vec![Self::LoginFailure],
            // The row the outbound dispatcher's consumer writes when a delivery
            // is dead-lettered (`<kind slug>.delivery_failed`).
            ("scim_push.delivery_failed", "Failure") => return vec![Self::ScimDeliveryFailed],
            (AUDIT_SIGNING_FAILED_ACTION, "Failure") => return vec![Self::AuditSigningFailed],
            _ => {}
        }
        let Some((method, pattern)) = action.split_once(' ') else {
            return vec![];
        };
        let Some(route) = route_without_mount(pattern) else {
            return vec![];
        };
        let event = match outcome {
            "Success" => success_event(method, route),
            "Failure" if is_sign_in(method, route) => Some(Self::LoginFailure),
            _ => None,
        };
        event.into_iter().collect()
    }
}

/// The REST mounts a route pattern may carry.
const ROUTE_MOUNTS: &[&str] = &["/api/v1", "/t/{tenant_id}"];

/// `pattern` without its REST mount, if it has one.
#[must_use]
pub fn route_without_mount(pattern: &str) -> Option<&str> {
    ROUTE_MOUNTS
        .iter()
        .find_map(|mount| pattern.strip_prefix(mount))
}

/// Whether a failed request on this route is a failed sign-in: a credential was
/// presented and refused. A first step (`opaque/login/start`, a WebAuthn
/// `start`) is not one.
fn is_sign_in(method: &str, route: &str) -> bool {
    method == "POST"
        && matches!(
            route,
            "/auth/login"
                | "/auth/opaque/login/finish"
                | "/auth/mfa/verify"
                | "/auth/mfa/setup/confirm"
                | "/auth/webauthn/setup/register/finish"
                | "/auth/webauthn/authenticate/finish"
                | "/auth/webauthn/authenticate/discoverable/finish"
                | "/auth/device"
                | "/auth/federation/oidc/callback"
                | "/auth/federation/oidc/callback/form"
                | "/auth/federation/oidc/callback/form/{config_id}"
                | "/auth/federation/oauth2/callback"
                | "/auth/federation/handoff"
                | "/auth/federation/saml/acs"
                | "/auth/federation/saml/acs/form"
        )
}

/// The event a successful request on this route raises.
fn success_event(method: &str, route: &str) -> Option<NotificationEventType> {
    use NotificationEventType as E;
    Some(match (method, route) {
        // Security events
        (
            "POST",
            "/auth/mfa/enroll"
            | "/auth/mfa/confirm"
            | "/auth/mfa/setup/confirm"
            | "/auth/webauthn/register/finish"
            | "/auth/webauthn/setup/register/finish"
            | "/users/{user_id}/reset-mfa",
        )
        | ("DELETE", "/users/{user_id}/mfa-methods/{method_id}") => E::MfaEnrollmentChanged,
        // QR14-1: a self-service password change notifies as a reset does.
        ("POST", "/auth/reset/confirm" | "/auth/password/change") => E::PasswordChanged,
        ("POST", "/auth/reset") => E::PasswordResetRequested,
        // Privilege events: every grant and membership is `role_assigned` (M-12).
        (
            "POST",
            "/roles/{role_id}/users"
            | "/roles/{role_id}/groups"
            | "/roles/{role_id}/service-accounts"
            | "/groups/{group_id}/members"
            | "/groups/{group_id}/service-accounts",
        ) => E::RoleAssigned,
        (
            "DELETE",
            "/roles/{role_id}/users/{user_id}"
            | "/roles/{role_id}/groups/{group_id}"
            | "/roles/{role_id}/service-accounts/{service_account_id}"
            | "/groups/{group_id}/members/{user_id}"
            | "/groups/{group_id}/service-accounts/{service_account_id}",
        ) => E::RoleUnassigned,
        ("POST", "/roles/{role_id}/permissions") => E::PermissionGranted,
        ("DELETE", "/roles/{role_id}/permissions/{permission_id}") => E::PermissionRevoked,
        // Certificate events. Signing a CSR is the same event as generation:
        // either way a certificate now exists under the CA.
        ("POST", "/certificates" | "/certificates/sign-csr") => E::CertificateIssued,
        ("POST", "/certificates/{id}/revoke") => E::CertificateRevoked,
        ("POST", "/organizations/{org_id}/ca-certificates/{id}/revoke") => E::CaCertificateRevoked,
        // User lifecycle events
        ("POST", "/users") => E::UserCreated,
        ("PUT", "/users/{user_id}") => E::UserUpdated,
        ("DELETE", "/users/{user_id}") => E::UserDeleted,
        ("POST", "/service-accounts") => E::ServiceAccountCreated,
        ("DELETE", "/service-accounts/{sa_id}") => E::ServiceAccountDeleted,
        _ => return None,
    })
}

impl std::fmt::Display for NotificationEventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoginFailure => write!(f, "login_failure"),
            Self::AccountLocked => write!(f, "account_locked"),
            Self::MfaEnrollmentChanged => {
                write!(f, "mfa_enrollment_changed")
            }
            Self::PasswordChanged => write!(f, "password_changed"),
            Self::PasswordResetRequested => {
                write!(f, "password_reset_requested")
            }
            Self::RoleAssigned => write!(f, "role_assigned"),
            Self::RoleUnassigned => write!(f, "role_unassigned"),
            Self::PermissionGranted => {
                write!(f, "permission_granted")
            }
            Self::PermissionRevoked => {
                write!(f, "permission_revoked")
            }
            Self::CertificateIssued => {
                write!(f, "certificate_issued")
            }
            Self::CertificateRevoked => {
                write!(f, "certificate_revoked")
            }
            Self::CaCertificateRevoked => {
                write!(f, "ca_certificate_revoked")
            }
            Self::UserCreated => write!(f, "user_created"),
            Self::UserDeleted => write!(f, "user_deleted"),
            Self::UserUpdated => write!(f, "user_updated"),
            Self::ServiceAccountCreated => {
                write!(f, "service_account_created")
            }
            Self::ServiceAccountDeleted => {
                write!(f, "service_account_deleted")
            }
            Self::ScimDeliveryFailed => write!(f, "scim_delivery_failed"),
            Self::AuditSigningFailed => write!(f, "audit_signing_failed"),
        }
    }
}

impl std::str::FromStr for NotificationEventType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "login_failure" => Ok(Self::LoginFailure),
            "account_locked" => Ok(Self::AccountLocked),
            "mfa_enrollment_changed" => Ok(Self::MfaEnrollmentChanged),
            "password_changed" => Ok(Self::PasswordChanged),
            "password_reset_requested" => Ok(Self::PasswordResetRequested),
            "role_assigned" => Ok(Self::RoleAssigned),
            "role_unassigned" => Ok(Self::RoleUnassigned),
            "permission_granted" => Ok(Self::PermissionGranted),
            "permission_revoked" => Ok(Self::PermissionRevoked),
            "certificate_issued" => Ok(Self::CertificateIssued),
            "certificate_revoked" => Ok(Self::CertificateRevoked),
            "ca_certificate_revoked" => Ok(Self::CaCertificateRevoked),
            "user_created" => Ok(Self::UserCreated),
            "user_deleted" => Ok(Self::UserDeleted),
            "user_updated" => Ok(Self::UserUpdated),
            "service_account_created" => Ok(Self::ServiceAccountCreated),
            "service_account_deleted" => Ok(Self::ServiceAccountDeleted),
            "scim_delivery_failed" => Ok(Self::ScimDeliveryFailed),
            "audit_signing_failed" => Ok(Self::AuditSigningFailed),
            other => Err(format!("invalid notification event type: {other}")),
        }
    }
}

// -----------------------------------------------------------------------
// Notification window (#551, T-117)
// -----------------------------------------------------------------------

/// The window a rule gets when none is given: of the events of one kind that
/// match one rule, the first in fifteen minutes is mailed and the rest are
/// counted (#551, T-117).
pub const DEFAULT_NOTIFICATION_WINDOW_MINUTES: u32 = 15;

/// The shortest window a rule may ask for. There is no "mail every event":
/// that is the flood T-117 is about, and an attacker chooses its rate.
pub const MIN_NOTIFICATION_WINDOW_MINUTES: u32 = 1;

/// The longest window a rule may ask for: a day. Past that, the count of what
/// was not mailed arrives too late to be an alert.
pub const MAX_NOTIFICATION_WINDOW_MINUTES: u32 = 1440;

fn default_window_minutes() -> u32 {
    DEFAULT_NOTIFICATION_WINDOW_MINUTES
}

/// What claiming a rule's notification window for one event decided (#551).
///
/// The window is per `(tenant, rule, event)` and lives in the datastore, so
/// every replica sees the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationWindowClaim {
    /// This event opens a new window: mail it. `suppressed` is how many events
    /// of the window before it were counted and not mailed (zero for the first
    /// window, or a quiet one).
    Opened {
        /// Events of the previous window that were not mailed.
        suppressed: u64,
    },
    /// A window is open: the event was counted, not mailed.
    Counted {
        /// When the open window ends. Until then a replica may count further
        /// events in memory instead of writing each (R1W2-01).
        open_until: DateTime<Utc>,
    },
    /// The claim kept losing a write conflict, so it wrote nothing: another
    /// claimant wrote the window in that instant, which leaves it open (R1W2-01).
    /// Not mailed, and **not counted** in the datastore: the caller counts the
    /// event itself and hands the count back with
    /// `NotificationWindowRepository::add_uncounted`.
    Contended,
}

// -----------------------------------------------------------------------
// Domain types
// -----------------------------------------------------------------------

/// A notification rule that determines which events trigger admin emails.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NotificationRule {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: String,
    pub events: Vec<NotificationEventType>,
    pub recipient_emails: Vec<String>,
    pub enabled: bool,
    /// Minutes in which one event type mails each recipient at most once
    /// (#551, T-117): the first event of a window is mailed, the rest are
    /// counted, and the next mail says how many were not sent. Between
    /// [`MIN_NOTIFICATION_WINDOW_MINUTES`] and
    /// [`MAX_NOTIFICATION_WINDOW_MINUTES`]; a rule stored before the field
    /// existed reads [`DEFAULT_NOTIFICATION_WINDOW_MINUTES`].
    #[serde(default = "default_window_minutes")]
    #[schema(minimum = 1, maximum = 1440, default = 15)]
    pub window_minutes: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Input for creating a notification rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateNotificationRule {
    pub tenant_id: Uuid,
    pub name: String,
    pub description: String,
    pub events: Vec<NotificationEventType>,
    pub recipient_emails: Vec<String>,
    /// The rule's window; `None` stores [`DEFAULT_NOTIFICATION_WINDOW_MINUTES`].
    #[serde(default)]
    pub window_minutes: Option<u32>,
}

/// Input for updating a notification rule. All fields are optional.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateNotificationRule {
    pub name: Option<String>,
    pub description: Option<String>,
    pub events: Option<Vec<NotificationEventType>>,
    pub recipient_emails: Option<Vec<String>>,
    pub enabled: Option<bool>,
    #[serde(default)]
    pub window_minutes: Option<u32>,
}

/// Whether `minutes` is a window a rule may ask for.
#[must_use]
pub const fn is_valid_window_minutes(minutes: u32) -> bool {
    minutes >= MIN_NOTIFICATION_WINDOW_MINUTES && minutes <= MAX_NOTIFICATION_WINDOW_MINUTES
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_type_display_from_str_roundtrip() {
        for kind in NotificationEventType::ALL {
            let s = kind.to_string();
            let parsed: NotificationEventType = s.parse().unwrap();
            assert_eq!(*kind, parsed);
        }
    }

    #[test]
    fn the_window_bounds_admit_the_default_and_refuse_zero_and_past_a_day() {
        assert!(is_valid_window_minutes(DEFAULT_NOTIFICATION_WINDOW_MINUTES));
        assert!(is_valid_window_minutes(MIN_NOTIFICATION_WINDOW_MINUTES));
        assert!(is_valid_window_minutes(MAX_NOTIFICATION_WINDOW_MINUTES));
        assert!(!is_valid_window_minutes(0));
        assert!(!is_valid_window_minutes(
            MAX_NOTIFICATION_WINDOW_MINUTES + 1
        ));
    }

    #[test]
    fn a_rule_serialized_before_the_window_existed_reads_the_default() {
        let rule: NotificationRule = serde_json::from_value(serde_json::json!({
            "id": Uuid::nil(),
            "tenant_id": Uuid::nil(),
            "name": "n",
            "description": "",
            "events": ["login_failure"],
            "recipient_emails": ["soc@example.com"],
            "enabled": true,
            "created_at": "2026-10-09T00:00:00Z",
            "updated_at": "2026-10-09T00:00:00Z",
        }))
        .unwrap();
        assert_eq!(rule.window_minutes, DEFAULT_NOTIFICATION_WINDOW_MINUTES);
    }

    #[test]
    fn all_constant_complete() {
        // 19 variants total
        assert_eq!(NotificationEventType::ALL.len(), 19);
    }

    /// P23W5-A4: the in-process dispatcher's `<kind>.delivery_abandoned` row (a
    /// delivery lost at a stop, or refused at enqueue) is not a dead letter, and
    /// no notification rule matches it: a restart must not mail the tenant's
    /// administrators as though a downstream were down.
    #[test]
    fn a_delivery_abandoned_row_is_no_notification_event() {
        for kind in ["webhook", "ssf_push", "scim_push", "ciba_ping"] {
            for outcome in ["Failure", "Success"] {
                assert!(
                    NotificationEventType::from_audit_action(
                        &format!("{kind}.delivery_abandoned"),
                        outcome
                    )
                    .is_empty(),
                    "{kind}.delivery_abandoned ({outcome})"
                );
            }
        }
    }

    #[test]
    fn unsigned_audit_rows_are_a_system_event() {
        let event = NotificationEventType::AuditSigningFailed;
        assert_eq!(
            NotificationEventType::from_audit_action(AUDIT_SIGNING_FAILED_ACTION, "Failure"),
            vec![event]
        );
        assert_eq!(event.to_db_string(), "audit_signing_failed");
        assert!(event.is_system_event());
    }

    #[test]
    fn a_scim_dead_letter_maps_from_the_dispatchers_audit_action() {
        // The consumer writes `<slug>.delivery_failed` with outcome `Failure`
        // (the `Debug` form of `AuditOutcome`, which is what the sink passes).
        assert_eq!(
            NotificationEventType::from_audit_action("scim_push.delivery_failed", "Failure"),
            vec![NotificationEventType::ScimDeliveryFailed]
        );
        assert_eq!(
            NotificationEventType::ScimDeliveryFailed.to_db_string(),
            "scim_delivery_failed"
        );
        assert!(NotificationEventType::ScimDeliveryFailed.is_system_event());
        // Nothing else of the dispatcher's vocabulary is an event: a retry in
        // progress, a success, another kind's dead letter.
        for (action, outcome) in [
            ("scim_push.delivery_attempt", "Failure"),
            ("scim_push.delivery_succeeded", "Success"),
            ("scim_push.delivery_failed", "Success"),
            ("webhook.delivery_failed", "Failure"),
            ("ssf_push.delivery_failed", "Failure"),
        ] {
            assert!(
                NotificationEventType::from_audit_action(action, outcome).is_empty(),
                "{action} ({outcome})"
            );
        }
        assert!(
            NotificationEventType::ALL
                .iter()
                .filter(|e| e.is_system_event())
                .count()
                == 2
        );
    }

    #[test]
    fn from_audit_action_login_failure() {
        // The path the audit middleware actually records — the auth routes are
        // mounted under `/api/v1/auth`, and this arm used to read `/auth/login`,
        // which nothing ever produced.
        let events = NotificationEventType::from_audit_action("POST /api/v1/auth/login", "Failure");
        assert_eq!(events, vec![NotificationEventType::LoginFailure]);
    }

    #[test]
    fn a_lockout_is_an_account_locked_event_and_a_refused_sign_in_is_not() {
        assert_eq!(
            NotificationEventType::from_audit_action(AUDIT_LOGIN_ACCOUNT_LOCKED_OUT, "Denied"),
            vec![NotificationEventType::AccountLocked]
        );
        // A `403` of the sign-in route is a suspended tenant or a factor that
        // must be set up first; a locked account is answered as a wrong
        // password is.
        assert!(
            NotificationEventType::from_audit_action("POST /api/v1/auth/login", "Denied")
                .is_empty()
        );
        // The lock that follows a reported address change is another event.
        assert!(NotificationEventType::from_audit_action("account.locked", "Success").is_empty());
    }

    #[test]
    fn every_unauthenticated_security_event_matches_its_served_path() {
        // The arms that were unreachable. Each is asserted against the
        // exact string `AuditMiddleware` builds — `"{method} {path}"` with the
        // path as served — because a plausible-looking prefix is exactly the
        // kind of mistake that compiles and then silently matches nothing.
        for (action, outcome, expected) in [
            (
                "POST /api/v1/auth/reset",
                "Success",
                NotificationEventType::PasswordResetRequested,
            ),
            (
                "POST /api/v1/auth/reset/confirm",
                "Success",
                NotificationEventType::PasswordChanged,
            ),
            (
                "POST /api/v1/auth/mfa/enroll",
                "Success",
                NotificationEventType::MfaEnrollmentChanged,
            ),
            (
                "POST /api/v1/auth/mfa/confirm",
                "Success",
                NotificationEventType::MfaEnrollmentChanged,
            ),
        ] {
            assert_eq!(
                NotificationEventType::from_audit_action(action, outcome),
                vec![expected],
                "`{action}` ({outcome}) must map to {expected}"
            );
        }
    }

    #[test]
    fn the_revocation_failure_row_is_a_password_changed_event_only_as_a_success() {
        // QR13-1: the credential did change, so the row is a `Success`; the
        // request row of the 500 (a `Failure`) maps to nothing.
        assert_eq!(
            NotificationEventType::from_audit_action(
                PASSWORD_CHANGED_REVOCATION_FAILED_ACTION,
                "Success"
            ),
            vec![NotificationEventType::PasswordChanged]
        );
        assert!(
            NotificationEventType::from_audit_action(
                PASSWORD_CHANGED_REVOCATION_FAILED_ACTION,
                "Failure"
            )
            .is_empty()
        );
        assert!(
            NotificationEventType::from_audit_action("POST /api/v1/auth/reset/confirm", "Failure")
                .is_empty()
        );
    }

    #[test]
    fn a_self_service_password_change_is_a_password_changed_event_only_as_a_success() {
        // QR14-1: unlike the five unauthenticated routes above, this one needs
        // a sign-in. A successful change notifies, as a reset does; the
        // request row of a refused change (a `Failure`) maps to nothing.
        assert_eq!(
            NotificationEventType::from_audit_action(
                "POST /api/v1/auth/password/change",
                "Success"
            ),
            vec![NotificationEventType::PasswordChanged]
        );
        assert!(
            NotificationEventType::from_audit_action(
                "POST /api/v1/auth/password/change",
                "Failure"
            )
            .is_empty()
        );
    }

    #[test]
    fn the_old_unprefixed_auth_paths_match_nothing() {
        // Pins the direction of the fix: if someone "restores" the short form,
        // this fails rather than quietly reintroducing five dead rules.
        for action in [
            "POST /auth/login",
            "POST /auth/reset",
            "POST /auth/reset/confirm",
            "POST /auth/mfa/enroll",
        ] {
            assert!(
                NotificationEventType::from_audit_action(action, "Success").is_empty()
                    && NotificationEventType::from_audit_action(action, "Failure").is_empty(),
                "`{action}` is not a path this server serves"
            );
        }
    }

    #[test]
    fn from_audit_action_user_created() {
        let events = NotificationEventType::from_audit_action("POST /api/v1/users", "Success");
        assert_eq!(events, vec![NotificationEventType::UserCreated]);
    }

    #[test]
    fn a_path_as_the_client_sent_it_matches_nothing() {
        // V-02: only the matched route pattern is compared, so no spelling of
        // an id can decide whether an event is raised.
        for action in [
            "DELETE /api/v1/users/9d2f3a7b-1c4e-4f8a-b2d6-5e9f1a3c7b8d",
            "DELETE /api/v1/users/urn:uuid:9d2f3a7b-1c4e-4f8a-b2d6-5e9f1a3c7b8d",
        ] {
            assert!(NotificationEventType::from_audit_action(action, "Success").is_empty());
        }
    }

    #[test]
    fn from_audit_action_with_route_template() {
        // Route templates like `{user_id}` must also normalise.
        let events =
            NotificationEventType::from_audit_action("PUT /api/v1/users/{user_id}", "Success");
        assert_eq!(events, vec![NotificationEventType::UserUpdated]);
    }

    #[test]
    fn from_audit_action_unknown() {
        let events =
            NotificationEventType::from_audit_action("GET /api/v1/something-random", "Success");
        assert!(events.is_empty());
    }

    #[test]
    fn to_db_string_matches_display() {
        for kind in NotificationEventType::ALL {
            assert_eq!(kind.to_db_string(), kind.to_string());
        }
    }

    #[test]
    fn from_str_invalid_returns_error() {
        let result = "bogus".parse::<NotificationEventType>();
        assert!(result.is_err());
    }
}
