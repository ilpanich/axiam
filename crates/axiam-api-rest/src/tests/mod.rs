//! Unit and integration tests for `axiam-api-rest` that live in dedicated
//! test modules under `src/tests/` (as opposed to the inline `#[cfg(test)]`
//! blocks in individual source files).

pub mod audit_export_clock_test;
pub mod authz_check_test;
pub mod retried_revocation_test;
pub mod route_openapi_parity_test;
pub mod user_invalidation_test;

/// `body` as a handler called directly takes it: sent as JSON, not read yet.
fn deferred_json<T: serde::de::DeserializeOwned + 'static>(
    body: serde_json::Value,
) -> crate::extractors::body::DeferredJson<T> {
    use actix_web::FromRequest;
    let (req, mut payload) = actix_web::test::TestRequest::post()
        .set_json(body)
        .to_http_parts();
    crate::extractors::body::DeferredJson::from_request(&req, &mut payload)
        .into_inner()
        .expect("a deferred body cannot fail")
}
