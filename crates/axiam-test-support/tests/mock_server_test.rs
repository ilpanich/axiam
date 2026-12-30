//! What the `MockServer` wrapper is for, and what it must not lose.
#![cfg(feature = "wiremock")]

use std::sync::mpsc;
use std::time::Duration;

use axiam_test_support::MockServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::coop;
use wiremock::matchers::method;
use wiremock::{Mock, ResponseTemplate};

/// Long enough for a loaded runner; a drop that returns at all takes
/// milliseconds.
const PATIENCE: Duration = Duration::from_secs(20);

/// Run `test` as `#[tokio::test]` would, on a thread that can be given up on:
/// `None` if it did not end in time (the thread is then left behind).
fn bounded<F>(patience: Duration, test: F) -> Option<std::thread::Result<()>>
where
    F: AsyncFnOnce() + Send + 'static,
{
    let (done, ended) = mpsc::channel();
    std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(test())
        }));
        let _ = done.send(outcome);
    });
    ended.recv_timeout(patience).ok()
}

/// One request on a connection that stays open after the answer, as a pooled
/// HTTP client's does.
async fn request(server: &wiremock::MockServer) -> TcpStream {
    let mut stream = TcpStream::connect(server.address()).await.expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nhost: mock\r\n\r\n")
        .await
        .expect("write");
    let mut answer = [0u8; 1024];
    assert!(stream.read(&mut answer).await.expect("read") > 0);
    stream
}

async fn expect_one_get(server: &wiremock::MockServer) {
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(server)
        .await;
}

/// The state in which wiremock's own drop blocks for ever. Nothing may be
/// awaited between this and the drop.
async fn spend_the_budget() {
    while coop::has_budget_remaining() {
        coop::consume_budget().await;
    }
}

/// The reason for the wrapper. If this fails, wiremock's drop no longer
/// blocks and the wrapper can go.
#[test]
fn wiremocks_own_drop_never_returns_from_a_spent_budget() {
    let outcome = bounded(Duration::from_secs(3), async || {
        let server = wiremock::MockServer::start().await;
        spend_the_budget().await;
        drop(server);
    });
    assert!(outcome.is_none(), "the plain drop returned");
}

#[test]
fn the_wrapper_drops_from_a_spent_budget_with_a_connection_open() {
    let outcome = bounded(PATIENCE, async || {
        let server = MockServer::start().await;
        expect_one_get(&server).await;
        let open = request(&server).await;
        spend_the_budget().await;
        drop(server);
        drop(open);
    });
    assert!(matches!(outcome, Some(Ok(()))), "hung or failed");
}

fn assert_unmet(outcome: Option<std::thread::Result<()>>) {
    let panic = outcome.expect("hung").expect_err("the test passed");
    let message = panic.downcast_ref::<String>().expect("a message");
    assert!(message.contains("Verifications failed"));
}

#[test]
fn an_unmet_expectation_still_fails_the_test() {
    assert_unmet(bounded(PATIENCE, async || {
        let server = MockServer::start().await;
        expect_one_get(&server).await;
    }));
}

#[test]
fn an_unmet_expectation_fails_from_a_spent_budget_too() {
    assert_unmet(bounded(PATIENCE, async || {
        let server = MockServer::start().await;
        expect_one_get(&server).await;
        spend_the_budget().await;
        drop(server);
    }));
}

#[test]
fn a_test_that_is_already_failing_keeps_its_own_message() {
    let panic = bounded(PATIENCE, async || {
        let server = MockServer::start().await;
        expect_one_get(&server).await;
        panic!("the first failure");
    })
    .expect("hung")
    .expect_err("the test passed");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"the first failure"));
}
