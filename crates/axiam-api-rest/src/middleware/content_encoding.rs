//! X-02: refuse an encoded request body.
//!
//! The size limits count what arrives, and a small compressed body expands far
//! past them before anyone has signed in. actix-web is built without its
//! `compress-*` features, so nothing would decode it; this answers `415` and
//! says why, instead of handing the compressed bytes to a parser.

use actix_web::body::{EitherBody, MessageBody};
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, HeaderMap};
use actix_web::middleware::Next;
use actix_web::{Error, HttpResponse};

/// Whether every `Content-Encoding` the request names is `identity` or empty.
fn is_identity(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_ENCODING).all(|value| {
        value.to_str().is_ok_and(|codings| {
            codings
                .split(',')
                .map(str::trim)
                .all(|coding| coding.is_empty() || coding.eq_ignore_ascii_case("identity"))
        })
    })
}

/// Answers `415` to an encoded request body without reading it.
pub async fn refuse_content_encoding<B: MessageBody>(
    req: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<EitherBody<B>>, Error> {
    if is_identity(req.headers()) {
        return Ok(next.call(req).await?.map_into_left_body());
    }
    // RFC 9110 §15.5.16: `Accept-Encoding` tells the client what would do.
    let refusal = HttpResponse::UnsupportedMediaType()
        .insert_header((ACCEPT_ENCODING, "identity"))
        .json(serde_json::json!({
            "error": "unsupported_media_type",
            "message": "compressed request bodies are not accepted; send the body unencoded",
        }));
    Ok(req.into_response(refusal).map_into_right_body())
}
