//! Whether a CA may still be relied on: itself, and every CA above it that
//! AXIAM has on record (TA-33).
//!
//! A tenant signing CA is not revoked with the organization CA that signed it,
//! so its own row does not say that the CA above it is gone.
//!
//! Costs nothing for an organization CA and one read by record id for a tenant
//! signing CA, whose parent is always an organization CA.

use chrono::{DateTime, Utc};

use crate::error::{AxiamError, AxiamResult};
use crate::models::certificate::{CaCertificate, CertificateStatus};
use crate::repository::CaCertificateRepository;

/// The most CAs a chain may have. AXIAM creates two; more is a loop in the
/// records.
const MAX_DEPTH: usize = 8;

/// What a CA's chain says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaChainStanding {
    /// The CA and every CA above it are active and in date.
    InForce,
    /// One of them is revoked, or expired by its status.
    NotActive,
    /// One of them has expired or is not valid yet.
    OutsideWindow,
    /// A CA that one of them names as its parent is not on record.
    Incomplete,
}

/// What `ca` and the CAs above it come to at `now`.
///
/// # Errors
///
/// A CA above `ca` could not be read. That is no verdict: a caller refuses, or
/// reports a fault of its own.
pub async fn standing<R: CaCertificateRepository>(
    repo: &R,
    ca: &CaCertificate,
    now: DateTime<Utc>,
) -> AxiamResult<CaChainStanding> {
    let mut own = own_standing(ca, now);
    let mut parent = ca.parent_ca_id;
    for _ in 1..MAX_DEPTH {
        let (CaChainStanding::InForce, Some(id)) = (own, parent) else {
            return Ok(own);
        };
        match repo.get_by_id(ca.organization_id, id).await {
            Ok(above) => {
                own = own_standing(&above, now);
                parent = above.parent_ca_id;
            }
            Err(AxiamError::NotFound { .. }) => return Ok(CaChainStanding::Incomplete),
            Err(e) => return Err(e),
        }
    }
    Ok(if parent.is_some() {
        CaChainStanding::Incomplete
    } else {
        own
    })
}

fn own_standing(ca: &CaCertificate, now: DateTime<Utc>) -> CaChainStanding {
    if ca.status != CertificateStatus::Active {
        CaChainStanding::NotActive
    } else if now < ca.not_before || now > ca.not_after {
        CaChainStanding::OutsideWindow
    } else {
        CaChainStanding::InForce
    }
}
