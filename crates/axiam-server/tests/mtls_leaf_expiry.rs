//! V-04 / N-051 (T-585): an expired client certificate is no identity on the
//! REST listener, on a resumed session and on a connection that stays open.
//!
//! TLS 1.3 resumption skips the client-certificate verifier: rustls restores
//! the certificate from the session without reading its dates again. So these
//! tests go through the real listener, `on_connect` hook and middleware.

mod mtls_common;
mod mtls_rest;

use std::time::{Duration, SystemTime};

use axiam_api_rest::config::ClientAuth;
use mtls_common::{ScratchDir, TestCa, client};
use mtls_rest::{connect, get, listen};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519,
    SanType,
};
use rustls::HandshakeKind;

/// How long the client leaves live; the tests sleep past it.
const LIFETIME: Duration = Duration::from_secs(8);

fn short_lived() -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .subject_alt_names
        .push(SanType::URI("spiffe://axiam/device".try_into().unwrap()));
    params.not_before = (SystemTime::now() - Duration::from_secs(60)).into();
    params.not_after = (SystemTime::now() + LIFETIME).into();
    params
}

/// A short-lived leaf of its own CA: `(ca_pem, (cert_pem, key_pem))`.
fn ca_issued() -> (String, (String, String)) {
    let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "External CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let leaf = short_lived()
        .signed_by(&key, &Issuer::from_params(&ca, &ca_key))
        .unwrap();
    (ca_pem, (leaf.pem(), key.serialize_pem()))
}

/// A short-lived self-signed leaf, with a CA bundle that did not issue it.
fn self_signed() -> (String, (String, String)) {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let leaf = short_lived().self_signed(&key).unwrap();
    (
        TestCa::new("Some CA").pem,
        (leaf.pem(), key.serialize_pem()),
    )
}

#[actix_web::test]
async fn an_expired_certificate_is_no_identity_on_the_rest_listener() {
    axiam_core::tls::install_process_default();
    let dir = ScratchDir::new();
    let server_ca = TestCa::new("Server CA");
    let (issuer, chained) = ca_issued();
    let (other, unchained) = self_signed();
    let anchors = issuer + &other;
    // `OptionalSelfSigned` first: the verifier of the first REST listener is the
    // process's, and what it accepts covers all three.
    let listeners = [
        (ClientAuth::OptionalSelfSigned, &unchained),
        (ClientAuth::Required, &chained),
        (ClientAuth::Optional, &chained),
    ]
    .map(|(mode, leaf)| {
        let addr = listen(mode, &dir, &server_ca, &anchors);
        (mode, addr, client(&server_ca.pem, leaf))
    });
    let served = (200, "certificate".to_owned());

    let mut open = Vec::new();
    for (mode, addr, client) in &listeners {
        let mut first = connect(*addr, client).await;
        assert_eq!(get(&mut first).await, served, "{mode:?}");
        let mut second = connect(*addr, client).await;
        assert_eq!(
            second.get_ref().1.handshake_kind(),
            Some(HandshakeKind::Resumed),
            "{mode:?}: resumption works"
        );
        assert_eq!(get(&mut second).await, served, "{mode:?}");
        open.push(second);
    }

    tokio::time::sleep(LIFETIME + Duration::from_secs(3)).await;

    let mut wrong = Vec::new();
    for ((mode, addr, client), mut kept) in listeners.iter().zip(open) {
        // N-051: the connection opened before the expiry.
        let answer = get(&mut kept).await;
        if answer.0 != 401 {
            wrong.push(format!("{mode:?}, open connection: {answer:?}"));
        }
        // V-04: new connections that resume the session.
        for _ in 0..2 {
            let mut late = connect(*addr, client).await;
            let kind = late.get_ref().1.handshake_kind();
            assert_eq!(kind, Some(HandshakeKind::Resumed), "{mode:?}");
            let answer = get(&mut late).await;
            if answer.0 != 401 {
                wrong.push(format!("{mode:?}, resumed: {answer:?}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "an expired certificate was still served: {wrong:#?}"
    );
}
