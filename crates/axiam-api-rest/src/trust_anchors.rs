//! What a change of the flagged mTLS trust anchors did to this process's
//! listeners, and the sentence that tells an administrator (H-142, S4-AB6).

use axiam_core::models::certificate::{CaCertificate, CertificateStatus};
use chrono::{DateTime, Utc};

/// What a reload did to one listener that verifies client certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerAnchors {
    /// It follows the flagged CAs, and now trusts this many.
    Flagged(usize),
    /// It follows the flagged CAs, but keeps the set it had.
    FlaggedNotApplied,
    /// It reads a bundle of the operator's, which holds this many CAs. A flag
    /// has no effect on it.
    Operator(usize),
    /// It reads a bundle of the operator's, which was not read again (it could
    /// not be, or the flagged CAs could not), and keeps the set it had.
    OperatorNotRead,
}

impl ListenerAnchors {
    /// How many CAs it trusts, `None` when it kept the set it had.
    fn count(self) -> Option<usize> {
        match self {
            Self::Flagged(count) | Self::Operator(count) => Some(count),
            Self::FlaggedNotApplied | Self::OperatorNotRead => None,
        }
    }
}

/// What a reload did, listener by listener. `None` for one that this process
/// does not have, or that does not verify client certificates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustAnchorsReloaded {
    /// The REST listener.
    pub https: Option<ListenerAnchors>,
    /// The gRPC listener.
    pub grpc: Option<ListenerAnchors>,
    /// The ids of the flagged CAs that are in force but whose stored
    /// certificate cannot be used, so that no listener trusts them (logged).
    pub unusable: Vec<String>,
}

impl TrustAnchorsReloaded {
    /// Whether every listener was reloaded.
    pub fn complete(&self) -> bool {
        [self.https, self.grpc]
            .into_iter()
            .flatten()
            .all(|listener| listener.count().is_some())
    }

    /// How many CAs are trusted for client authentication: by the REST
    /// listener, or, without one, by a gRPC listener that follows the flagged
    /// CAs. `None` when that listener was not reloaded or there is none.
    pub fn trusted_anchors(&self) -> Option<usize> {
        match (self.https, self.grpc) {
            (Some(https), _) => https.count(),
            (None, Some(ListenerAnchors::Flagged(count))) => Some(count),
            _ => None,
        }
    }

    /// Whether the change is not in force on some listener that it concerns,
    /// or there is none it could concern yet.
    pub(crate) fn restart_required(&self) -> bool {
        !self.complete() || self.trusted_anchors().is_none()
    }

    /// What the change of `ca`'s flag, now saved, means for this server.
    pub(crate) fn message(&self, ca: &CaCertificate, now: DateTime<Utc>) -> String {
        use ListenerAnchors::{Flagged, FlaggedNotApplied, Operator, OperatorNotRead};
        let enabled = ca.mtls_trust_anchor;
        let listeners = [("HTTPS", self.https), ("gRPC", self.grpc)];
        let named = |wanted: fn(ListenerAnchors) -> bool| {
            let names: Vec<_> = listeners
                .iter()
                .filter(|(_, listener)| listener.is_some_and(wanted))
                .map(|(name, _)| *name)
                .collect();
            match names.as_slice() {
                [] => None,
                [one] => Some(format!("{one} listener")),
                _ => Some("HTTPS and gRPC listeners".to_owned()),
            }
        };
        // Why a CA that is flagged is trusted by no listener all the same.
        let not_trusted = if !enabled {
            None
        } else if ca.status != CertificateStatus::Active {
            Some("this CA is revoked")
        } else if ca.not_after <= now {
            Some("this CA has expired")
        } else if self.unusable.contains(&ca.id.to_string()) {
            Some("the stored certificate of this CA cannot be used (the server's log says why)")
        } else {
            None
        };

        let mut text = Vec::new();
        if let Some(reason) = not_trusted {
            text.push(format!(
                "The flag is saved, but {reason}, so it is not in the mTLS client trust store."
            ));
        } else if self.https.is_none() && self.grpc.is_none() {
            text.push(if enabled {
                "This CA will be added to the mTLS client trust store when the server next starts \
                 with a listener that verifies clients. Clients presenting a certificate it \
                 issued will then be verified by TLS itself."
                    .to_owned()
            } else {
                "The flag is removed. This server has no listener that verifies clients.".to_owned()
            });
        } else if let Some(following) = named(|l| matches!(l, Flagged(_))) {
            let count = listeners.iter().find_map(|(_, listener)| match listener {
                Some(Flagged(count)) => Some(*count),
                _ => None,
            });
            let count = count.unwrap_or_default();
            text.push(if enabled {
                format!(
                    "This CA is now in the mTLS client trust store of this server's {following}. \
                     Clients presenting a certificate it issued are verified by TLS itself, on \
                     connections opened from now on; other replicas follow shortly. {count} \
                     CA(s) are trusted."
                )
            } else {
                format!(
                    "This CA is no longer in the mTLS client trust store of this server's \
                     {following}. Certificates it issued no longer authenticate a client there \
                     on connections opened from now on; other replicas follow shortly, and \
                     established connections keep the verifier they handshook with. {count} \
                     CA(s) remain trusted."
                )
            });
        } else {
            text.push(
                if enabled {
                    "The flag is saved."
                } else {
                    "The flag is removed."
                }
                .into(),
            );
        }
        if let Some(behind) = named(|l| l == FlaggedNotApplied) {
            text.push(format!(
                "The change could not be applied to the running {behind}, which still trusts the \
                 CAs it trusted before. The server tries again by itself; its log says why it \
                 failed."
            ));
        }
        for (name, listener, variable) in [
            ("HTTPS", self.https, "AXIAM__SERVER__TLS__CLIENT_CA_PATH"),
            ("gRPC", self.grpc, "AXIAM__GRPC_TLS_CLIENT_CA_PATH"),
        ] {
            let Some(own @ (Operator(_) | OperatorNotRead)) = listener else {
                continue;
            };
            // H-142: the flag decides nothing there.
            text.push(format!(
                "The flag does not change what this server's {name} listener trusts: it reads \
                 the bundle configured in {variable}. {}",
                if enabled {
                    "Certificates this CA issued are accepted there only if that bundle holds \
                     the CA."
                } else {
                    "If that bundle holds this CA, certificates it issued are still accepted \
                     there until you take it out of the bundle and change a flag or restart."
                }
            ));
            if own == OperatorNotRead {
                text.push(
                    "That bundle was not read again just now, so the listener keeps the CAs \
                     it had; the server's log says why."
                        .to_owned(),
                );
            }
        }
        text.join(" ")
    }
}
