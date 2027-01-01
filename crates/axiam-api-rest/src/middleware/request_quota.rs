//! The in-process per-route rate limiter: an actix-web layer over a keyed
//! [`governor`] limiter (TA-80).
//!
//! [`RequestQuota`] spends one cell of its key's allowance per request, when the
//! request arrives and whatever its method or its answer, and passes it on or
//! refuses it. It fails closed: a request its [`BucketKey`] has no key for is
//! refused too. What a route's limit, key and place among the other layers are
//! is decided in `server.rs`; this module knows none of it.
//!
//! The decision is synchronous and touches one shard of the map. A request that
//! is passed on costs no allocation beyond its key.

use std::hash::Hash;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use actix_web::body::{BoxBody, EitherBody};
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header::{ContentType, HeaderName, HeaderValue, RETRY_AFTER};
use actix_web::{Error, HttpResponse, ResponseError};
use futures::TryFutureExt;
use futures::future::{Either, MapOk, Ready, ready};
use governor::clock::Clock;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};

/// Derives the bucket a request is counted in.
pub trait BucketKey {
    /// What the limiter's map is keyed on.
    type Key: Clone + Eq + Hash;

    /// The request's bucket, or why it has none; such a request is refused.
    fn bucket_key(&self, req: &ServiceRequest) -> Result<Self::Key, NoBucketKey>;
}

/// A request for which no bucket can be derived; it is refused with a `500`
/// that says this text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NoBucketKey(pub &'static str);

impl ResponseError for NoBucketKey {}

/// The limiter, as an actix-web layer.
///
/// All services one value is wrapped around share its map; each call of
/// [`RequestQuota::per_minute`] makes a map of its own.
pub struct RequestQuota<E: BucketKey> {
    shared: Arc<Shared<E>>,
}

struct Shared<E: BucketKey> {
    keys: E,
    limiter: Arc<DefaultKeyedRateLimiter<E::Key>>,
}

impl<E: BucketKey> RequestQuota<E> {
    /// Admit `requests` a minute per key: a burst of that many, of which one
    /// comes back every 60/`requests` seconds.
    pub fn per_minute(requests: NonZeroU32, keys: E) -> Self {
        Self {
            shared: Arc::new(Shared {
                keys,
                limiter: Arc::new(RateLimiter::keyed(Quota::per_minute(requests))),
            }),
        }
    }

    /// The limiter itself, for the sweep that drops replenished cells: it
    /// evicts nothing on its own.
    pub fn limiter(&self) -> &Arc<DefaultKeyedRateLimiter<E::Key>> {
        &self.shared.limiter
    }
}

impl<E: BucketKey> Shared<E> {
    /// Spend one cell of the request's bucket; `Some` is how long to wait for
    /// the next one when none is left.
    fn spend(&self, req: &ServiceRequest) -> Result<Option<Duration>, NoBucketKey> {
        let key = self.keys.bucket_key(req)?;
        Ok(self.limiter.check_key(&key).err().map(|until| {
            let now = self.limiter.clock().now();
            until.wait_time_from(now)
        }))
    }
}

/// The wait again, sent beside `Retry-After`.
const X_RATELIMIT_AFTER: HeaderName = HeaderName::from_static("x-ratelimit-after");

/// The `429` every route's in-process limiter answers with (D-03):
/// `{"error":"rate_limit_exceeded","retry_after":<seconds>}` and the same
/// number in `Retry-After` and `x-ratelimit-after`, rounded down.
pub fn too_many_requests(wait: Duration) -> HttpResponse {
    let secs = wait.as_secs();
    let header = HeaderValue::from(secs);
    HttpResponse::TooManyRequests()
        .content_type(ContentType::json())
        .insert_header((X_RATELIMIT_AFTER, header.clone()))
        .insert_header((RETRY_AFTER, header))
        .body(format!(
            r#"{{"error":"rate_limit_exceeded","retry_after":{secs}}}"#
        ))
}

impl<S, B, E> Transform<S, ServiceRequest> for RequestQuota<E>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    E: BucketKey,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = RequestQuotaService<S, E>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, inner: S) -> Self::Future {
        ready(Ok(RequestQuotaService {
            inner,
            shared: Arc::clone(&self.shared),
        }))
    }
}

/// One service behind a [`RequestQuota`].
pub struct RequestQuotaService<S, E: BucketKey> {
    inner: S,
    shared: Arc<Shared<E>>,
}

/// The passed-on request's answer, its body marked as the inner service's.
type PassedOn<F, B> = MapOk<F, fn(ServiceResponse<B>) -> ServiceResponse<EitherBody<B>>>;

impl<S, B, E> Service<ServiceRequest> for RequestQuotaService<S, E>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    E: BucketKey,
{
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Error = Error;
    type Future = Either<PassedOn<S::Future, B>, Ready<Result<Self::Response, Self::Error>>>;

    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        match self.shared.spend(&req) {
            Ok(None) => Either::Left(
                self.inner
                    .call(req)
                    .map_ok(ServiceResponse::map_into_left_body as fn(_) -> _),
            ),
            Ok(Some(wait)) => {
                let res = req.into_response(too_many_requests(wait));
                Either::Right(ready(Ok(res.map_into_right_body())))
            }
            Err(no_key) => Either::Right(ready(Err(no_key.into()))),
        }
    }
}
