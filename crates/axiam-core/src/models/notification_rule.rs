//! Notification rule model for admin email notifications on critical events.
//!
//! Notification rules allow tenant administrators to configure which
//! events trigger email alerts and who receives them.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::account_lockout::AUDIT_LOGIN_ACCOUNT_LOCKED_OUT;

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
    ];

    /// Whether this event is raised by an AXIAM background process rather than
    /// by a caller: its audit row names no actor, and the notification mail
    /// must not describe the absence of one as "an unauthenticated caller".
    #[must_use]
    pub const fn is_system_event(self) -> bool {
        matches!(self, Self::ScimDeliveryFailed)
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
    /// Audit middleware records actions with actual request paths (e.g.
    /// `POST /api/v1/users/9d2f…`). This method normalises dynamic
    /// path segments (UUIDs, hex IDs) to `{id}` before matching, so
    /// both route templates and real paths are handled correctly.
    ///
    /// # The paths must be the ones actually served
    ///
    /// Five arms of this table used to read `/auth/…` while every auth route is
    /// mounted under `/api/v1/auth/…` (see `axiam-api-rest`'s `auth_scope`), so
    /// `login_failure`, `account_locked` (now an action of its own),
    /// `password_changed`, `password_reset_requested` and
    /// `mfa_enrollment_changed` — the five
    /// security events an administrator is most likely to want an alert for —
    /// could never match anything. A prefix that is merely *plausible* is not
    /// checked by the compiler; `notification_event_paths_match_served_routes`
    /// in `axiam-api-rest`'s tests is what checks it now.
    pub fn from_audit_action(action: &str, outcome: &str) -> Vec<Self> {
        let normalised = normalise_audit_action(action);
        match (normalised.as_str(), outcome) {
            // Security events
            ("POST /api/v1/auth/login", "Failure") => {
                vec![Self::LoginFailure]
            }
            // Not a request's row: a locked account answers `401`, as a wrong
            // password does.
            (AUDIT_LOGIN_ACCOUNT_LOCKED_OUT, "Denied") => {
                vec![Self::AccountLocked]
            }
            ("POST /api/v1/auth/mfa/enroll", "Success")
            | ("POST /api/v1/auth/mfa/confirm", "Success")
            | ("POST /api/v1/auth/mfa/setup/confirm", "Success") => {
                vec![Self::MfaEnrollmentChanged]
            }
            ("PUT /api/v1/users/{id}", "Success") => {
                // Password changes are tracked via a dedicated action
                vec![Self::UserUpdated]
            }
            ("POST /api/v1/auth/reset/confirm", "Success") => {
                vec![Self::PasswordChanged]
            }
            // QR14-1: a successful self-service password change notifies as a
            // reset does. The failed-revocation case is the row below.
            ("POST /api/v1/auth/password/change", "Success") => {
                vec![Self::PasswordChanged]
            }
            // QR13-1: the row a password reset or change writes when the
            // credential committed but the session revocation failed (the
            // request row of that response is a `Failure`).
            (PASSWORD_CHANGED_REVOCATION_FAILED_ACTION, "Success") => {
                vec![Self::PasswordChanged]
            }
            ("POST /api/v1/auth/reset", "Success") => {
                vec![Self::PasswordResetRequested]
            }
            // Privilege events
            ("POST /api/v1/roles/{id}/users", "Success") => {
                vec![Self::RoleAssigned]
            }
            ("DELETE /api/v1/roles/{id}/users/{id}", "Success") => vec![Self::RoleUnassigned],
            ("POST /api/v1/roles/{id}/permissions", "Success") => {
                vec![Self::PermissionGranted]
            }
            ("DELETE /api/v1/roles/{id}/permissions/{id}", "Success") => {
                vec![Self::PermissionRevoked]
            }
            // Certificate events
            ("POST /api/v1/certificates", "Success") => {
                vec![Self::CertificateIssued]
            }
            // The same event as generation: what an operator watching this
            // wants to know is that a certificate now exists under their CA,
            // which is equally true whichever way the key was made. A separate
            // event would split one subscription into two and quietly stop
            // telling anybody who had only subscribed to the first.
            ("POST /api/v1/certificates/sign-csr", "Success") => {
                vec![Self::CertificateIssued]
            }
            ("POST /api/v1/certificates/{id}/revoke", "Success") => vec![Self::CertificateRevoked],
            ("POST /api/v1/organizations/{id}/ca-certificates/{id}/revoke", "Success") => {
                vec![Self::CaCertificateRevoked]
            }
            // User lifecycle events
            ("POST /api/v1/users", "Success") => {
                vec![Self::UserCreated]
            }
            ("DELETE /api/v1/users/{id}", "Success") => {
                vec![Self::UserDeleted]
            }
            ("POST /api/v1/service-accounts", "Success") => {
                vec![Self::ServiceAccountCreated]
            }
            ("DELETE /api/v1/service-accounts/{id}", "Success") => {
                vec![Self::ServiceAccountDeleted]
            }
            // Provisioning events. This action is not an HTTP request: it is the
            // row the outbound dispatcher's consumer writes when a delivery is
            // dead-lettered (`<kind slug>.delivery_failed`, outcome `Failure`),
            // so it has no method or path to normalise.
            ("scim_push.delivery_failed", "Failure") => vec![Self::ScimDeliveryFailed],
            _ => vec![],
        }
    }
}

/// Normalise an audit action string by replacing dynamic path segments
/// (UUIDs, hex strings of 8+ chars) with the placeholder `{id}`.
///
/// This lets the match table use a single canonical form regardless
/// of whether the action was recorded with the route template
/// (`/users/{user_id}`) or the real path (`/users/9d2f3a…`).
fn normalise_audit_action(action: &str) -> String {
    // Split on first space to separate method from path.
    let (method, path) = match action.split_once(' ') {
        Some(pair) => pair,
        None => return action.to_string(),
    };

    let normalised_segments: Vec<&str> = path
        .split('/')
        .map(|seg| if is_dynamic_segment(seg) { "{id}" } else { seg })
        .collect();

    format!("{method} {}", normalised_segments.join("/"))
}

/// Returns `true` if a path segment looks like a dynamic ID:
/// - a UUID (8-4-4-4-12 hex with dashes), or
/// - a hex string of 8+ characters, or
/// - any `{...}` route template placeholder.
fn is_dynamic_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    // Route-template placeholders like `{user_id}`
    if seg.starts_with('{') && seg.ends_with('}') {
        return true;
    }
    // UUID: 32 hex + 4 dashes = 36 chars
    if seg.len() == 36 && seg.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return true;
    }
    // Hex string of 8+ chars (covers short IDs, SurrealDB record IDs)
    seg.len() >= 8 && seg.chars().all(|c| c.is_ascii_hexdigit())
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
        // 18 variants total
        assert_eq!(NotificationEventType::ALL.len(), 18);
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
                == 1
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
    fn from_audit_action_with_real_uuid_path() {
        // Audit middleware records actual UUIDs — must still match.
        let events = NotificationEventType::from_audit_action(
            "DELETE /api/v1/users/9d2f3a7b-1c4e-4f8a-b2d6-5e9f1a3c7b8d",
            "Success",
        );
        assert_eq!(events, vec![NotificationEventType::UserDeleted]);
    }

    #[test]
    fn from_audit_action_with_real_uuid_nested_path() {
        let events = NotificationEventType::from_audit_action(
            "DELETE /api/v1/roles/aabbccdd-1122-3344-5566-778899aabbcc/users/11223344-5566-7788-99aa-bbccddeeff00",
            "Success",
        );
        assert_eq!(events, vec![NotificationEventType::RoleUnassigned]);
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
    fn normalise_preserves_static_segments() {
        assert_eq!(
            normalise_audit_action("POST /api/v1/users"),
            "POST /api/v1/users"
        );
    }

    #[test]
    fn normalise_replaces_uuid_segments() {
        assert_eq!(
            normalise_audit_action("DELETE /api/v1/users/9d2f3a7b-1c4e-4f8a-b2d6-5e9f1a3c7b8d"),
            "DELETE /api/v1/users/{id}"
        );
    }

    #[test]
    fn normalise_replaces_template_placeholders() {
        assert_eq!(
            normalise_audit_action("PUT /api/v1/users/{user_id}"),
            "PUT /api/v1/users/{id}"
        );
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
