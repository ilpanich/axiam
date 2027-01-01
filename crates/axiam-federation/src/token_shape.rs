//! What kind of JWT a provider-issued token is, judged by its shape.
//!
//! One definition, read by two checks that point in opposite directions:
//!
//! * X4 ([`crate::token_exchange`]) accepts an **access token** as an RFC 8693
//!   subject token and refuses anything carrying an ID-token marker or a
//!   refresh/logout type.
//! * Native sign-in ([`crate::native_login`]) accepts **only an ID token** and
//!   refuses an access-token-shaped JWT.
//!
//! Were the marker list written twice, a marker added to one side and not the
//! other would open exactly the hole each check closes: an ID token buying an
//! API credential through X4, or an access token buying a sign-in here. So the
//! lists live here and both modules read them.

/// Claims that are legal only in an OIDC ID token: `nonce` (OIDC Core
/// §3.1.3.7) and the hashes of §3.3.2.11 / §3.2.2.9.
///
/// The order is the order X4 reports them in, and is part of its behaviour.
pub(crate) const ID_TOKEN_ONLY_CLAIMS: [&str; 4] = ["nonce", "at_hash", "c_hash", "s_hash"];

/// `typ` values (JOSE header or claim, after [`normalize_typ`]) that name an ID
/// token.
pub(crate) const ID_TOKEN_TYPES: [&str; 2] = ["id_token", "id+jwt"];

/// `typ` values that name a token which is neither an access token nor an ID
/// token: a refresh token, an offline token, a logout token. Neither path
/// accepts one.
pub(crate) const NEITHER_ACCESS_NOR_ID_TYPES: [&str; 4] =
    ["refresh", "refresh_token", "offline", "logout+jwt"];

/// `typ` values that name an access token (RFC 9068 §2.1). Native sign-in
/// refuses them; X4 has no need to name them, because it refuses by marker
/// rather than requiring one.
pub(crate) const ACCESS_TOKEN_TYPES: [&str; 1] = ["at+jwt"];

/// A `typ` as compared: trimmed, ASCII-lowercased, an `application/` media-type
/// prefix removed (RFC 7515 §4.1.9 allows it to be omitted).
pub(crate) fn normalize_typ(typ: &str) -> String {
    let lowered = typ.trim().to_ascii_lowercase();
    match lowered.strip_prefix("application/") {
        Some(rest) => rest.to_owned(),
        None => lowered,
    }
}

/// Whether X4 refuses a token whose (normalized) `typ` is this: an ID token
/// type, or one that is neither an access nor an ID token.
pub(crate) fn refused_as_subject_token(normalized: &str) -> bool {
    ID_TOKEN_TYPES.contains(&normalized) || NEITHER_ACCESS_NOR_ID_TYPES.contains(&normalized)
}

/// Whether native sign-in refuses a token whose (normalized) `typ` is this: an
/// access token type, or one that is neither an access nor an ID token.
pub(crate) fn refused_as_native_id_token(normalized: &str) -> bool {
    ACCESS_TOKEN_TYPES.contains(&normalized) || NEITHER_ACCESS_NOR_ID_TYPES.contains(&normalized)
}

/// Whether a token says by itself that it is an access token: the RFC 9068
/// `typ`, the `Bearer` Keycloak writes into its `typ` claim, or the `scp` claim
/// of Entra ID and Okta, which neither puts into an ID token.
///
/// X4 asks this only of a token addressed to a login client of the provider,
/// which an ID token always is (H-090). Any other access token needs no mark.
pub(crate) fn says_it_is_an_access_token(
    header_typ: Option<&str>,
    claim_typ: Option<&str>,
    has_scp: bool,
) -> bool {
    has_scp
        || [header_typ, claim_typ].into_iter().flatten().any(|typ| {
            let typ = normalize_typ(typ);
            ACCESS_TOKEN_TYPES.contains(&typ.as_str()) || typ == "bearer"
        })
}

/// The largest time claim read: the end of the year 9999.
const MAX_NUMERIC_DATE: f64 = 253_402_300_799.0;

/// A time claim as whole seconds (H-089). `Ok(None)` when absent; `Err` when it
/// is not an RFC 7519 §2 `NumericDate` from 0 to [`MAX_NUMERIC_DATE`] — a
/// fraction is one, `null` or a string is not. `round` is `floor` for `exp` and
/// `ceil` for `nbf` and `iat`, so no token lives longer for its fraction.
///
/// Checked before any arithmetic, so a hostile value cannot overflow or wrap.
pub(crate) fn numeric_date(
    claim: Option<&serde_json::Value>,
    round: fn(f64) -> f64,
) -> Result<Option<i64>, ()> {
    let Some(claim) = claim else { return Ok(None) };
    claim
        .as_f64()
        .filter(|n| (0.0..=MAX_NUMERIC_DATE).contains(n))
        .map(|n| Some(round(n) as i64))
        .ok_or(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two refusals partition the named types: no `typ` is acceptable to
    /// both paths, and an ID-token type is refused by exactly one of them.
    #[test]
    fn no_named_type_is_accepted_by_both_paths() {
        for t in ID_TOKEN_TYPES
            .iter()
            .chain(&NEITHER_ACCESS_NOR_ID_TYPES)
            .chain(&ACCESS_TOKEN_TYPES)
        {
            assert!(
                refused_as_subject_token(t) || refused_as_native_id_token(t),
                "{t} is refused by at least one path"
            );
        }
        for t in ID_TOKEN_TYPES {
            assert!(refused_as_subject_token(t) && !refused_as_native_id_token(t));
        }
        for t in ACCESS_TOKEN_TYPES {
            assert!(!refused_as_subject_token(t) && refused_as_native_id_token(t));
        }
    }

    /// H-090: only a mark that no ID token carries counts.
    #[test]
    fn only_a_mark_of_an_access_token_says_it_is_one() {
        for (header, claim, scp) in [
            (Some("application/at+jwt"), None, false),
            (Some("JWT"), Some("at+jwt"), false),
            (Some("JWT"), Some("Bearer"), false),
            (None, None, true),
        ] {
            assert!(says_it_is_an_access_token(header, claim, scp));
        }
        for (header, claim) in [(None, None), (Some("JWT"), None), (Some("JWT"), Some("ID"))] {
            assert!(!says_it_is_an_access_token(header, claim, false));
        }
    }

    #[test]
    fn a_typ_is_compared_without_case_whitespace_or_media_type_prefix() {
        assert_eq!(normalize_typ(" Application/ID+JWT "), "id+jwt");
        assert_eq!(normalize_typ("at+jwt"), "at+jwt");
        assert_eq!(normalize_typ("JWT"), "jwt");
    }
}
