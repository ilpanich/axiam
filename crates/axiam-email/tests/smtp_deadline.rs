//! V-01 (T-582): one SMTP exchange ends, whatever the server does. The server
//! is one a tenant chose, and `lettre` bounds only the TCP connect.

use std::time::{Duration, Instant};

use axiam_core::models::email::SmtpConfig;
use axiam_email::egress::{
    AddressPolicy, EmailEgress, PROVIDER_UNREACHABLE, SMTP_EXCHANGE_DEADLINE,
};
use axiam_email::message::EmailMessage;
use axiam_email::provider::EmailProvider;
use axiam_email::providers::smtp::SmtpProvider;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

const DEADLINE: Duration = Duration::from_millis(500);
/// How long the test waits before it calls a send stuck.
const PATIENCE: Duration = Duration::from_secs(10);

/// `drip`: send a multi-line greeting that never ends; else say nothing.
async fn stalling_server(drip: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if drip && socket.write_all(b"220-x\r\n").await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

async fn ends_at_the_deadline(name: &str, drip: bool, starttls: bool) {
    let port = stalling_server(drip).await;
    let egress = EmailEgress::new(AddressPolicy::new().admitting_loopback_for_tests())
        .with_smtp_deadline_for_tests(DEADLINE);
    let provider = SmtpProvider::new(
        &SmtpConfig {
            host: "127.0.0.1".into(),
            port,
            username: "user".into(),
            password: axiam_test_support::test_password(),
            starttls,
        },
        egress,
    )
    .unwrap();
    let message = EmailMessage {
        to: "someone@example.com".into(),
        subject: "s".into(),
        html_body: None,
        text_body: Some("b".into()),
    };
    let started = Instant::now();
    let result = tokio::time::timeout(
        PATIENCE,
        provider.send("AXIAM", "noreply@example.com", None, &message),
    )
    .await
    .unwrap_or_else(|_| {
        panic!(
            "V-01: {name}: send() still pending after {:?}",
            started.elapsed()
        )
    });
    // The one answer of every failed connection (#529).
    let error = result.expect_err("nothing was delivered").to_string();
    assert!(error.contains(PROVIDER_UNREACHABLE), "{name}: {error}");
}

#[tokio::test]
async fn a_server_that_stays_silent_after_the_connect_does_not_hold_the_send() {
    tokio::join!(
        ends_at_the_deadline("STARTTLS, silent", false, true),
        ends_at_the_deadline("implicit TLS, silent", false, false),
    );
}

#[tokio::test]
async fn a_dripped_greeting_does_not_hold_the_send() {
    ends_at_the_deadline("STARTTLS, dripped greeting", true, true).await;
}

#[test]
fn the_deadline_of_a_deployment_is_sixty_seconds() {
    assert_eq!(SMTP_EXCHANGE_DEADLINE, Duration::from_secs(60));
}
