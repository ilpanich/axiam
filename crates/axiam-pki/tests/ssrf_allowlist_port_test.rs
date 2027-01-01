//! H-100: an entry of `AXIAM__PKI__SSRF_ALLOWED_HOSTS` may name a port.
//!
//! Its own binary because the list is installed once per process.

use axiam_pki::ssrf::{SsrfError, resolve_and_pick, set_allowed_hosts};

#[tokio::test]
async fn an_entry_with_a_port_exempts_that_port_only() {
    set_allowed_hosts(["localhost:8443".to_owned(), "127.0.0.1".to_owned()]);

    resolve_and_pick("localhost", 8443, false)
        .await
        .expect("the listed port");
    for port in [22, 443] {
        assert!(
            matches!(
                resolve_and_pick("localhost", port, false).await,
                Err(SsrfError::Blocked)
            ),
            "port {port} is not listed"
        );
    }
    // An entry without a port keeps meaning every port.
    for port in [22, 8443] {
        resolve_and_pick("127.0.0.1", port, false)
            .await
            .expect("a host entry");
    }
}
