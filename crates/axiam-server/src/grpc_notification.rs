//! The audit log of the gRPC listener, which hands its notifiable rows to the
//! tenant's notification rules (TA-66, R-11).
//!
//! A gRPC call writes its row itself, so the request-audit middleware never
//! sees it: a password refused by `ValidateCredentials` would reach no
//! `login_failure` rule without this.

use std::sync::Arc;

use axiam_audit::middleware::CHANNEL_CAPACITY;
use axiam_audit::{AuditEventSink, NotifyEveryRow, NotifyingAuditLog, QueuedSink};

/// Every row appended to `audit`, a notifiable one queued for `sink`. Queued,
/// so that a call never waits on the rules and a flood is bounded as REST's is;
/// the rules' window decides what is mailed.
pub fn grpc_audit_log<A, T>(
    audit: A,
    sink: Arc<dyn AuditEventSink>,
    tenants: T,
) -> NotifyingAuditLog<A, T> {
    NotifyingAuditLog::new(
        audit,
        Arc::new(QueuedSink::spawn(sink, CHANNEL_CAPACITY)),
        tenants,
        Arc::new(NotifyEveryRow),
    )
}
