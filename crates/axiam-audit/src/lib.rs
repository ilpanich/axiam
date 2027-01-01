//! AXIAM Audit — Structured audit logging with append-only storage.

pub mod account_lockout;
pub mod dead_letter;
pub mod loss;
pub mod middleware;
pub mod notification;
pub mod service;

pub use account_lockout::{AccountLockoutAudit, NotifyEveryRow, PasswordDisabledNotice};
pub use dead_letter::{DEAD_LETTER_FILE_ENV, DeadLetterWriter};
pub use loss::{RequestAuditLoss, RequestAuditLossSnapshot};
pub use middleware::{
    AuditAttribution, AuditEvent, AuditEventSink, AuditMiddleware, AuditOrganization,
    AuditRequestMetadata, AuditSignInAttempt, AuditSupplementalRow, ClientIpRule,
    PENDING_ORGANIZATION_WAIT, PendingAuditOrganization, QueuedSink, raise_notification,
};
pub use notification::{
    NotificationDispatcher, NotificationGate, NotificationSink, NotifyingAuditLog,
};
pub use service::AuditService;
