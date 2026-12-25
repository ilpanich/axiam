//! The first leg of an authorization request that demands an interaction
//! (H-009, #1035).
//!
//! `prompt=login`, `prompt=consent`, `prompt=select_account` and `max_age=0`
//! send the browser from `/oauth2/authorize` to the sign-in page and back. The
//! marker the browser comes back with is a query parameter anybody can write,
//! so it proves nothing about a sign-in. This record does: it is written when
//! the browser is sent away, and the return leg is admitted only when it names
//! a live record of its own, carries the request the record was written for, and
//! the session authenticated after [`LoginHop::created_at`].
//!
//! The shape is [`crate::models::saml_authn_request`]'s. A row is not a
//! credential: it names a tenant and a client and an instant. Only SHA-256
//! digests of the handle (in the `return_to`) and of the binding cookie's value
//! are stored, so a handle copied into another browser, or read out of the
//! database, buys nothing.

use chrono::{DateTime, Utc};
use uuid::Uuid;

/// How long a record lives: ten minutes, the time a person has to finish the
/// sign-in page. The same bound as
/// [`crate::models::saml_authn_request::PENDING_SAML_REQUEST_TTL_SECS`].
pub const LOGIN_HOP_TTL_SECS: i64 = 600;

/// What the first leg stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLoginHop {
    /// The tenant the authorization request acts in.
    pub tenant_id: Uuid,
    /// The `client_id` of the authorization request.
    pub client_id: String,
    /// SHA-256 (hex) of the authorization request the browser was sent away
    /// with: its query string, without AXIAM's own markers. The return leg must
    /// carry the same one, so a record serves one request and not another of
    /// the same client.
    pub request_digest: String,
    /// Whether the sign-in page was told to authenticate the user afresh.
    /// `false` only for a question (`prompt=consent`, `prompt=select_account`)
    /// put to a browser that held no session: any sign-in answers that one,
    /// also through a provider that authenticated the user earlier.
    pub reauthenticate: bool,
    /// SHA-256 (hex) of the opaque handle the browser carries.
    pub handle_hash: String,
    /// SHA-256 (hex) of the browser-binding cookie's value.
    pub binding_hash: String,
    /// When the browser was sent to the sign-in page.
    pub created_at: DateTime<Utc>,
    /// When the row stops being usable (and, after that, sweepable).
    pub expires_at: DateTime<Utc>,
}

/// A stored first leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginHop {
    /// See [`NewLoginHop::client_id`].
    pub client_id: String,
    /// See [`NewLoginHop::request_digest`].
    pub request_digest: String,
    /// See [`NewLoginHop::reauthenticate`].
    pub reauthenticate: bool,
    /// See [`NewLoginHop::binding_hash`].
    pub binding_hash: String,
    /// See [`NewLoginHop::created_at`].
    pub created_at: DateTime<Utc>,
}
