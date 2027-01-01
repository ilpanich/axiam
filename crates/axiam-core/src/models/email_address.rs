//! An account's address: its format, when two are the same, and who vouches
//! for it (M-1).

use chrono::{DateTime, Utc};

use crate::error::{AxiamError, AxiamResult};

/// Who an account's address comes from.
///
/// Every source but [`Self::Owner`] vouches for the address: it proved it or
/// has the authority to assign it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailSource {
    /// The account's own holder, who has proved nothing yet.
    Owner,
    /// The address received a link and somebody followed it, or a reviewer
    /// confirmed the person.
    Verification,
    /// An administrator, for an account other than their own.
    Administrator,
    /// The provisioning client (SCIM), for an account other than its own.
    Scim,
    /// The tenant's directory.
    Directory,
    /// The address was there before AXIAM recorded sources, and the audit log
    /// does not show that the account's holder changed it (M-2).
    Upgrade,
}

impl EmailSource {
    /// Every source.
    pub const ALL: [Self; 6] = [
        Self::Owner,
        Self::Verification,
        Self::Administrator,
        Self::Scim,
        Self::Directory,
        Self::Upgrade,
    ];

    /// The stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Verification => "verification",
            Self::Administrator => "administrator",
            Self::Scim => "scim",
            Self::Directory => "directory",
            Self::Upgrade => "upgrade",
        }
    }

    /// The source spelled `value`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == value)
    }

    /// Whether the source vouches for the address.
    #[must_use]
    pub const fn vouches(self) -> bool {
        !matches!(self, Self::Owner)
    }
}

/// Who an address comes from, and since when.
///
/// It names the address it speaks for. A write that changes the address and
/// forgets this record therefore leaves an address nobody vouches for.
#[derive(Clone, PartialEq, Eq)]
pub struct EmailProvenance {
    pub source: EmailSource,
    pub at: DateTime<Utc>,
    pub address: String,
}

/// `Debug` omits the address.
impl std::fmt::Debug for EmailProvenance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailProvenance")
            .field("source", &self.source)
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// The form in which two addresses are the same one: without surrounding
/// whitespace and without regard to letter case. For comparing only; an
/// address is stored, shown and mailed as it was written.
#[must_use]
pub fn fold_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Refuse what is not an address: one `@` between a local part and a domain
/// with a dot, and no whitespace or control character anywhere. Such a value
/// would be a second spelling of somebody else's address for whoever trims it.
///
/// # Errors
///
/// [`AxiamError::Validation`].
pub fn validate_email_format(email: &str) -> AxiamResult<()> {
    let well_formed = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && domain.contains('.') && !domain.contains('@')
    }) && !email.contains(|c: char| c.is_whitespace() || c.is_control());
    if well_formed {
        Ok(())
    } else {
        Err(AxiamError::Validation {
            message: "email must be a valid email address".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_reads_back_as_it_is_stored() {
        for source in EmailSource::ALL {
            assert_eq!(EmailSource::parse(source.as_str()), Some(source));
            assert_eq!(source.vouches(), source != EmailSource::Owner);
        }
        assert_eq!(EmailSource::parse("somebody"), None);
    }

    #[test]
    fn an_address_is_validated_and_compared() {
        for good in ["a@b.c", "First.Last+tag@sub.example.com"] {
            validate_email_format(good).unwrap();
        }
        for bad in [
            "",
            "a",
            "@b.c",
            "a@",
            "a@b",
            "a@b@c.d",
            " a@b.c",
            "a@b.c ",
            "a@b.c\n",
            "a b@c.d",
            "a@b.c\u{a0}",
            "a@b.c\0",
        ] {
            assert!(validate_email_format(bad).is_err(), "{bad:?}");
        }
        assert_eq!(fold_email(" Victim@Example.COM "), "victim@example.com");
    }
}
