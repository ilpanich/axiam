//! R-04 (T-585): a client certificate whose intermediate or trust anchor has
//! expired is no identity on the REST listener, although the certificate itself
//! has not. Resumption verifies nothing again, so these tests go through the
//! real listener, `on_connect` hook and middleware.
//!
//! A binary of its own, because the REST verifier is a process-global set once:
//! here it must be one that accepts no self-asserted certificate.

mod mtls_chains;
mod mtls_common;
mod mtls_rest;

use std::time::Duration;

use axiam_api_rest::config::ClientAuth;
use mtls_chains::{LIFETIME, cases};
use mtls_common::{ScratchDir, TestCa, client};
use mtls_rest::{connect, get, listen};
use rustls::HandshakeKind;

#[actix_web::test]
async fn an_expired_ca_ends_the_identities_below_it_on_the_rest_listener() {
    axiam_core::tls::install_process_default();
    let dir = ScratchDir::new();
    let server_ca = TestCa::new("Server CA");
    let (anchors, cases) = cases();
    let listeners = [ClientAuth::Optional, ClientAuth::Required]
        .map(|mode| (mode, listen(mode, &dir, &server_ca, &anchors)));
    let served = (200, "certificate".to_owned());

    let mut open = Vec::new();
    for (mode, addr) in listeners {
        for case in &cases {
            let what = format!("{mode:?}, {}", case.name);
            let client = client(&server_ca.pem, &case.identity);
            assert_eq!(
                get(&mut connect(addr, &client).await).await,
                served,
                "{what}"
            );
            let mut second = connect(addr, &client).await;
            assert_eq!(
                second.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Resumed),
                "{what}: resumption works"
            );
            assert_eq!(get(&mut second).await, served, "{what}");
            open.push((what, addr, case.still_valid, client, second));
        }
    }

    tokio::time::sleep(LIFETIME + Duration::from_secs(3)).await;

    let mut wrong = Vec::new();
    for (what, addr, still_valid, client, mut kept) in open {
        // The path this connection was verified through has expired.
        let answer = get(&mut kept).await;
        if answer.0 != 401 {
            wrong.push(format!("{what}, open connection: {answer:?}"));
        }
        for _ in 0..2 {
            let mut late = connect(addr, &client).await;
            let kind = late.get_ref().1.handshake_kind();
            assert_eq!(kind, Some(HandshakeKind::Resumed), "{what}");
            let answer = get(&mut late).await;
            if answer.0 != if still_valid { 200 } else { 401 } {
                wrong.push(format!("{what}, resumed: {answer:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
