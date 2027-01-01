//! AXIAM Core — Domain types, repository traits, and error definitions.

/// `Debug` that shows the type's name and no field, for a type that holds a
/// secret (a password, a token, a key): what is not printed cannot be logged.
#[macro_export]
macro_rules! redacted_debug {
    ($($type:ident),+ $(,)?) => {$(
        impl ::std::fmt::Debug for $type {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.debug_struct(::std::stringify!($type)).finish_non_exhaustive()
            }
        }
    )+};
}

#[cfg(feature = "at-rest")]
pub mod at_rest;
pub mod audit_evidence;
pub mod audit_minimisation;
pub mod ca_chain;
pub mod ca_keys;
pub mod crypto_policy;
pub mod error;
pub mod forwarded_for;
pub mod id;
pub mod ip_class;
pub mod limiter_sweep;
pub mod limits;
pub mod membership_approval;
pub mod models;
pub mod outbound;
pub mod permission_scope;
pub mod personal_data;
pub mod provisioning;
pub mod repository;
pub mod revocation_feed;
pub mod secrets;
pub mod session_end;
pub mod string_list;
pub mod subject_credentials;
#[cfg(feature = "tls")]
pub mod tls;

#[cfg(test)]
mod redaction_tests;
