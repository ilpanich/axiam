//! `client_auth = off` beside a `client_ca_path` of the operator's (N-054).
//!
//! At boot a flagged CA turns verification on, over the operator's own bundle
//! (`mtls_anchors::plan`), and without one the listener asks nobody for a
//! certificate. A flag set while the server runs must come to the same, and not
//! install the flagged CAs in the bundle's place until the next start.
//!
//! Its own binary with one `#[test]`, as the REST verifier is a process-global
//! set once.

mod mtls_common;
mod mtls_connect;

use std::sync::Arc;

use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_server::tls::{build_rustls_server_config, reload_trust_anchors};
use mtls_common::{ScratchDir, TestCa, client};
use mtls_connect::connect;
use rcgen::SanType;

#[test]
fn a_live_flag_reads_the_bundle_the_next_boot_would() {
    let dir = ScratchDir::new();
    let server_ca = TestCa::new("Server CA");
    let (cert, key) = server_ca.leaf(SanType::DnsName("localhost".try_into().unwrap()));
    let (curated, flagged) = (TestCa::new("The operator's"), TestCa::new("Flagged"));
    let tls = TlsConfig {
        enabled: true,
        cert_path: Some(dir.write("server.pem", &cert)),
        key_path: Some(dir.write("server.key", &key)),
        client_auth: ClientAuth::Off,
        client_ca_path: Some(dir.write("operator/ca.pem", &curated.pem)),
        ..TlsConfig::default()
    };
    let listener = Arc::new(build_rustls_server_config(&tls).unwrap());
    // Whether a client of `ca` is known by its certificate; `None` when the
    // handshake fails.
    let accepts = |ca: &TestCa| {
        let leaf = ca.leaf(SanType::URI("spiffe://axiam/device".try_into().unwrap()));
        connect(&listener, &client(&server_ca.pem, &leaf))
            .ok()
            .map(|(known, _)| known)
    };
    let nobody_is_asked = (Some(false), Some(false));
    assert_eq!((accepts(&curated), accepts(&flagged)), nobody_is_asked);

    assert_eq!(reload_trust_anchors(&flagged.pem, None).unwrap(), Some(1));
    assert_eq!(accepts(&flagged), None, "the next boot would not trust it");
    assert_eq!(accepts(&curated), Some(true), "the next boot would");

    assert_eq!(reload_trust_anchors("", None).unwrap(), None);
    assert_eq!((accepts(&curated), accepts(&flagged)), nobody_is_asked);
}
