//! Drain the request body of a call that a layer above tonic rejected outright.
//!
//! # The bug this exists to prevent (h2 `GOAWAY: ENHANCE_YOUR_CALM`)
//!
//! The rate-limit layers on this listener reject by returning a
//! `RESOURCE_EXHAUSTED` response and **dropping the request** — they never read
//! its body, because they never need it. That is the natural way to write a
//! short-circuiting `tower` layer, and on HTTP/1.1 it would be harmless.
//!
//! On HTTP/2 it is not, because of how `h2` defends itself against DATA-frame
//! floods (the CVE-2019-9513 family). Every inbound DATA frame smaller than
//! `DEFAULT_DATA_FRAME_OVERHEAD_THRESHOLD` (256 B) charges the difference
//! against a per-connection budget of `256 * 100 = 25_600`, and that budget is
//! replenished **only** when the application actually reads the frame
//! (`h2::proto::streams::Streams::poll_data` → `Counts::release_data_frame`).
//! A body that is dropped unread is never refunded.
//!
//! A unary gRPC request body is 5 bytes on the wire (one compression flag plus
//! a four-byte length, with an empty message), so each rejected call costs
//! `256 - 5 = 251` and the budget is gone after `25_600 / 251 = 102` of them.
//! At that point `h2` concludes it is being flooded and kills the whole
//! connection with `GOAWAY(ENHANCE_YOUR_CALM, "too_many_data_frames")`.
//!
//! The `grpc_infra` benchmark cell reproduces this exactly: rejected calls fail
//! with `UNAVAILABLE` at iteration 101, 203, 305, 407, … — one dead connection
//! every 102 rejections, like clockwork.
//!
//! # Why that is a real defect and not a benchmark artifact
//!
//! The listener is answering "you are over your quota" by destroying the
//! caller's connection, which is worse than the rejection itself in three ways:
//!
//!   - **Collateral damage.** HTTP/2 multiplexes, so the `GOAWAY` also kills
//!     every *unrelated* in-flight RPC on that connection. One throttled
//!     method takes down calls that were within their quota.
//!   - **It inverts the cost of rate limiting.** Each `GOAWAY` forces the
//!     client to reconnect, and on this listener that means a fresh TLS
//!     handshake — orders of magnitude more server CPU than the request that
//!     was refused. A cheap client-side flood against the unauthenticated
//!     infrastructure family (reflection / health, which carries the fixed
//!     `INFRA_PER_SEC` ceiling precisely because it is unauthenticated) becomes
//!     an amplified handshake load. The limiter turns into a DoS lever.
//!   - **It is indistinguishable from a server fault.** The client sees
//!     `UNAVAILABLE`, not `RESOURCE_EXHAUSTED`, so a correctly-throttled caller
//!     cannot tell "back off" from "this server is broken".
//!
//! `h2` 0.4.21 refunds the frames of a body that is dropped unread as well, so
//! with that version the connection survives without this layer. The layer
//! stays: that refund is an internal of `h2`, not a promise of its interface.
//!
//! # What this layer does
//!
//! It hands the inner stack a body that reads through a slot it keeps a handle
//! on. If the inner stack answers without consuming that body, the leftover is
//! drained here — which is exactly the `poll_data` that refunds `h2`'s budget.
//! On the admitted path the body has already been consumed by the time the
//! response resolves, so the drain finds nothing and costs a lock and a branch.
//!
//! # Why the drain is bounded (A-01)
//!
//! Whoever sends the refused call chooses how long its body is, and needs no
//! token to be refused. The drain therefore keeps nothing and stops at the
//! first of two limits, after which the body is dropped, the answer goes out
//! and `h2` resets the stream (`NO_ERROR`, RFC 9113 section 8.1), so that a
//! client still sending reads its `grpc-status`:
//!
//!   - `MAX_DRAIN_BYTES`. Each frame counts as at least
//!     `MIN_FRAME_CHARGE`, so this also bounds the number of frames: a run
//!     of empty or one-byte frames ends after 256 of them. Beyond that, `h2`'s
//!     own flood defence judges the connection, which is its job.
//!   - `MAX_DRAIN_TIME`, for a client that sends slowly or not at all.
//!
//! The byte limit may be exceeded by the last frame, which `h2` had received
//! already. What `h2` buffers before anyone reads is bounded by its receive
//! windows (1 MiB per connection), as for any other call.
//!
//! The drain runs before the answer and not in a task of its own: it then
//! stays under the per-connection concurrency limit and ends when the client
//! goes away. An honest refused call has its whole body on the way with its
//! headers, so it does not wait for a limit.
//!
//! # Why the drain is gated on a trailers-only response
//!
//! Draining is only correct when nobody else still wants the body. A response
//! that carries `grpc-status` in its **headers** is a trailers-only gRPC error,
//! which is the wire shape produced by `tonic::Status::into_http()` — what every
//! refusal on this listener uses: both rate limiters (this crate's
//! `too_many_requests_response`, and `tower_governor`'s own
//! `From<GovernorError> for Response<tonic::body::Body>`), the tenant and
//! revocation layers, the `AuthInterceptor` and the unknown-method fallback. A
//! call that succeeds answers with `grpc-status` in its *trailers* instead.
//!
//! That distinction is what keeps this safe if a **streaming** method is ever
//! added. Every RPC on this surface is unary today, but for a client-streaming
//! or bidirectional call the handler goes on reading the request body *after*
//! the response future resolves. Draining unconditionally would consume that
//! stream out from under the handler and hang the call.
//!
//! The shape alone does not prove that no handler ran, though: tonic answers a
//! handler's own error the same way. So the layer takes the body only if the
//! inner stack has dropped its end of it. A unary handler has by then; what it
//! left unread (a message over the size cap, say) is drained within the same
//! limits.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http::{Request, Response};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use tonic::body::Body;
use tower::{Layer, Service};

/// How much of a refused call's body is read before the rest is given up. A
/// unary request is one or two frames; the refund described in the module docs
/// matters only for frames under 256 bytes, so there is no reason to read a
/// large message to its end.
const MAX_DRAIN_BYTES: usize = 64 * 1024;

/// What a frame costs at least, however short it is. The threshold below which
/// `h2` counts a DATA frame as overhead.
const MIN_FRAME_CHARGE: usize = 256;

/// How long the answer to a refused call waits for the rest of its body. Long
/// enough for a DATA frame that was lost and sent again.
const MAX_DRAIN_TIME: Duration = Duration::from_secs(1);

/// The request body, parked where [`DrainRejectedBody`] can reclaim whatever
/// the inner stack did not read. `None` means fully consumed.
type BodySlot = Arc<Mutex<Option<Body>>>;

/// Locks `slot`, recovering the guard if a previous holder panicked.
///
/// A poisoned lock here would mean some other task panicked mid-body; that is
/// not a reason to panic this task too, and the worst case is that a body is
/// drained twice (a no-op) or not at all (the pre-existing behaviour).
fn lock(slot: &BodySlot) -> std::sync::MutexGuard<'_, Option<Body>> {
    slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A body that reads through a [`BodySlot`], so the layer keeps a handle on
/// whatever is left when the inner stack drops the request.
struct SlotBody {
    slot: BodySlot,
}

impl HttpBody for SlotBody {
    type Data = bytes::Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        // `SlotBody` holds only an `Arc`, so it is `Unpin` and the inner body
        // can be polled in place.
        let mut guard = lock(&self.get_mut().slot);
        let Some(inner) = guard.as_mut() else {
            return Poll::Ready(None);
        };
        let polled = Pin::new(inner).poll_frame(cx);
        // End of stream: empty the slot so the drain below knows there is
        // nothing owing, and so a second poll cannot touch a finished body.
        if matches!(polled, Poll::Ready(None)) {
            *guard = None;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        lock(&self.slot)
            .as_ref()
            .is_none_or(HttpBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        lock(&self.slot)
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), HttpBody::size_hint)
    }
}

/// Whether `res` is a trailers-only gRPC response: a refusal, or a handler's
/// own error. See the module docs for why this is the gate.
fn is_trailers_only(res: &Response<Body>) -> bool {
    res.headers().contains_key("grpc-status")
}

/// Reads and discards `body`, within the limits the module docs give.
///
/// Reading is the whole point: `poll_data` is what refunds `h2`'s
/// small-DATA-frame budget. A body that errors ends the drain like one that is
/// complete; the response is already decided and must not change.
async fn drain(mut body: Body) {
    let mut budget = MAX_DRAIN_BYTES;
    let read = async {
        while budget > 0
            && let Some(Ok(frame)) = body.frame().await
        {
            let len = frame.data_ref().map_or(0, bytes::Bytes::len);
            budget = budget.saturating_sub(len.max(MIN_FRAME_CHARGE));
        }
    };
    let _ = tokio::time::timeout(MAX_DRAIN_TIME, read).await;
}

/// [`Layer`] producing [`DrainRejectedBody`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DrainRejectedBodyLayer;

impl<S> Layer<S> for DrainRejectedBodyLayer {
    type Service = DrainRejectedBody<S>;

    fn layer(&self, inner: S) -> Self::Service {
        DrainRejectedBody { inner }
    }
}

/// Drains the request body of any call answered without reading it.
///
/// Wire this OUTSIDE the rate-limit layers — on `Server::builder()` that means
/// adding it FIRST, since tonic runs the first-added layer first.
#[derive(Clone, Debug)]
pub struct DrainRejectedBody<S> {
    inner: S,
}

impl<S> Service<Request<Body>> for DrainRejectedBody<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        // Standard clone-and-swap so the returned future owns a ready copy —
        // same convention as the rate-limit services on this listener.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        let (parts, body) = req.into_parts();
        let slot: BodySlot = Arc::new(Mutex::new(Some(body)));
        let req = Request::from_parts(parts, Body::new(SlotBody { slot: slot.clone() }));

        Box::pin(async move {
            let res = inner.call(req).await?;
            if is_trailers_only(&res) {
                // `into_inner` gives the body only once the inner stack has
                // dropped its handle: a task that still reads it keeps it.
                let unread = Arc::into_inner(slot)
                    .and_then(|slot| slot.into_inner().unwrap_or_else(|e| e.into_inner()));
                if let Some(unread) = unread {
                    drain(unread).await;
                }
            }
            Ok(res)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A body that records whether it was ever polled to end-of-stream.
    struct ProbeBody {
        drained: Arc<AtomicBool>,
        frames: usize,
    }

    impl HttpBody for ProbeBody {
        type Data = bytes::Bytes;
        type Error = tonic::Status;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.frames == 0 {
                self.drained.store(true, Ordering::SeqCst);
                return Poll::Ready(None);
            }
            self.frames -= 1;
            Poll::Ready(Some(Ok(Frame::data(bytes::Bytes::from_static(
                b"\0\0\0\0\0",
            )))))
        }
    }

    fn probe() -> (Arc<AtomicBool>, Body) {
        let drained = Arc::new(AtomicBool::new(false));
        let body = Body::new(ProbeBody {
            drained: drained.clone(),
            frames: 1,
        });
        (drained, body)
    }

    /// The inner service ignores the request body entirely, exactly as the
    /// rate-limit layers do when they reject.
    #[derive(Clone)]
    struct RejectUnread;

    impl Service<Request<Body>> for RejectUnread {
        type Response = Response<Body>;
        type Error = std::convert::Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<Body>) -> Self::Future {
            drop(req); // the body is never read — this is the bug being fixed
            Box::pin(async {
                Ok(tonic::Status::resource_exhausted("rate limit exceeded").into_http())
            })
        }
    }

    /// An inner service that answers like a routed RPC: no `grpc-status`
    /// header, and it leaves the request body alone.
    #[derive(Clone)]
    struct RoutedUnread;

    impl Service<Request<Body>> for RoutedUnread {
        type Response = Response<Body>;
        type Error = std::convert::Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<Body>) -> Self::Future {
            drop(req);
            Box::pin(async { Ok(Response::new(Body::empty())) })
        }
    }

    #[tokio::test]
    async fn drains_the_body_of_a_rejected_call() {
        let (drained, body) = probe();
        let mut svc = DrainRejectedBodyLayer.layer(RejectUnread);
        let res = svc.call(Request::new(body)).await.unwrap();

        assert_eq!(res.headers().get("grpc-status").unwrap(), "8");
        assert!(
            drained.load(Ordering::SeqCst),
            "a rejected call's body must be read to end-of-stream, or h2's \
             small-DATA-frame budget is never refunded and the connection dies \
             after ~102 rejections"
        );
    }

    #[tokio::test]
    async fn leaves_a_routed_call_body_alone() {
        let (drained, body) = probe();
        let mut svc = DrainRejectedBodyLayer.layer(RoutedUnread);
        let _res = svc.call(Request::new(body)).await.unwrap();

        assert!(
            !drained.load(Ordering::SeqCst),
            "a response tonic actually routed carries grpc-status in its \
             trailers, so this layer must not touch the request body — a \
             streaming handler is still reading it"
        );
    }

    #[tokio::test]
    async fn a_body_the_inner_stack_consumed_is_not_drained_twice() {
        let (drained, body) = probe();
        let slot: BodySlot = Arc::new(Mutex::new(Some(body)));
        let wrapped = Body::new(SlotBody { slot: slot.clone() });

        // Consume it the way tonic would on an admitted unary call.
        let _ = wrapped.collect().await;
        assert!(drained.load(Ordering::SeqCst));
        assert!(
            lock(&slot).is_none(),
            "reaching end-of-stream must empty the slot so the drain is a no-op"
        );
    }

    /// A body that never ends: it yields `frame` for ever, or stays pending
    /// once `ready_frames` are used up. It counts what is polled out of it,
    /// which is what the server accepted from the client.
    struct EndlessBody {
        frame: usize,
        ready_frames: usize,
        polled: Arc<Polled>,
    }

    #[derive(Default)]
    struct Polled {
        frames: AtomicUsize,
        bytes: AtomicUsize,
    }

    /// Where the test gives up on a drain that does not stop by itself, so
    /// that the unbounded case fails an assertion instead of eating the memory.
    const GIVE_UP_FRAMES: usize = 100_000;

    impl HttpBody for EndlessBody {
        type Data = bytes::Bytes;
        type Error = tonic::Status;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.polled.frames.load(Ordering::SeqCst) == GIVE_UP_FRAMES {
                return Poll::Ready(None);
            }
            if self.ready_frames == 0 {
                return Poll::Pending;
            }
            self.ready_frames -= 1;
            self.polled.frames.fetch_add(1, Ordering::SeqCst);
            self.polled.bytes.fetch_add(self.frame, Ordering::SeqCst);
            static ZEROS: [u8; 16 * 1024] = [0; 16 * 1024];
            Poll::Ready(Some(Ok(Frame::data(bytes::Bytes::from_static(
                &ZEROS[..self.frame],
            )))))
        }
    }

    /// Refuses a call whose body is an [`EndlessBody`]; returns what the drain
    /// polled out of it.
    async fn refuse_endless(frame: usize, ready_frames: usize) -> Arc<Polled> {
        let polled = Arc::new(Polled::default());
        let body = Body::new(EndlessBody {
            frame,
            ready_frames,
            polled: polled.clone(),
        });
        let mut svc = DrainRejectedBodyLayer.layer(RejectUnread);
        let res = tokio::time::timeout(Duration::from_secs(10), svc.call(Request::new(body)))
            .await
            .expect("a refused call is answered although its body never ends")
            .unwrap();
        assert_eq!(res.headers().get("grpc-status").unwrap(), "8");
        polled
    }

    /// A-01: the drain accepts no more than its budget, plus the part of the
    /// last frame that crosses it.
    #[tokio::test]
    async fn an_endless_body_is_drained_up_to_the_byte_budget() {
        let frame = 16 * 1024;
        let polled = refuse_endless(frame, usize::MAX).await;
        let bytes = polled.bytes.load(Ordering::SeqCst);
        assert!(
            bytes < MAX_DRAIN_BYTES + frame,
            "the drain accepted {bytes} bytes of a refused call"
        );
    }

    /// A-01: frames of one byte, or of none, must exhaust the budget too.
    #[tokio::test]
    async fn an_endless_run_of_tiny_frames_is_bounded() {
        for frame in [0, 1] {
            let polled = refuse_endless(frame, usize::MAX).await;
            let frames = polled.frames.load(Ordering::SeqCst);
            assert!(
                frames <= MAX_DRAIN_BYTES / MIN_FRAME_CHARGE,
                "the drain accepted {frames} frames of {frame} bytes"
            );
        }
    }

    /// A-01: a client that stops sending without ending the body gets its
    /// answer after the time budget, not after the listener's 30 s timeout.
    #[tokio::test]
    async fn a_body_that_stalls_does_not_hold_the_answer() {
        let started = std::time::Instant::now();
        refuse_endless(5, 1).await;
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// Answers in the shape of a refusal while a task it spawned still reads
    /// the body.
    #[derive(Clone)]
    struct RefusedWhileReading(tokio::sync::mpsc::UnboundedSender<Body>);

    impl Service<Request<Body>> for RefusedWhileReading {
        type Response = Response<Body>;
        type Error = std::convert::Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<Body>) -> Self::Future {
            self.0.send(req.into_body()).unwrap();
            Box::pin(async { Ok(tonic::Status::internal("handler error").into_http()) })
        }
    }

    /// A handler's own error has the shape of a refusal too, so that shape
    /// alone does not prove that nobody reads the body any more.
    #[tokio::test]
    async fn a_body_the_inner_stack_still_holds_is_left_to_it() {
        let (drained, body) = probe();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut svc = DrainRejectedBodyLayer.layer(RefusedWhileReading(tx));
        let _res = svc.call(Request::new(body)).await.unwrap();

        assert!(!drained.load(Ordering::SeqCst));
        let read = rx.recv().await.unwrap().collect().await.unwrap();
        assert_eq!(
            read.to_bytes().len(),
            5,
            "the reader must not see a cut body"
        );
    }
}
