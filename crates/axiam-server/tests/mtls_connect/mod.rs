//! An in-memory handshake against a listener's configuration.

use std::sync::Arc;

use rustls::HandshakeKind;
use rustls::pki_types::ServerName;

/// Pump handshake records between two in-memory rustls connections until both
/// finish or one errors. Returns the first processing error.
pub fn drive_handshake(
    client: &mut rustls::Connection,
    server: &mut rustls::Connection,
) -> Result<(), rustls::Error> {
    for _ in 0..16 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        let mut rd: &[u8] = &buf;
        while !rd.is_empty() {
            server.read_tls(&mut rd).unwrap();
        }
        server.process_new_packets()?;

        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        let mut rd: &[u8] = &buf;
        while !rd.is_empty() {
            client.read_tls(&mut rd).unwrap();
        }
        client.process_new_packets()?;

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    Ok(())
}

/// One connection: whether the listener accepted the client's certificate, and
/// how the handshake went. `Err` when it refused the handshake.
pub fn connect(
    server: &Arc<rustls::ServerConfig>,
    client: &Arc<rustls::ClientConfig>,
) -> Result<(bool, HandshakeKind), rustls::Error> {
    let mut client: rustls::Connection =
        rustls::ClientConnection::new(client.clone(), ServerName::try_from("localhost").unwrap())
            .unwrap()
            .into();
    let mut server: rustls::Connection = rustls::ServerConnection::new(server.clone())
        .unwrap()
        .into();
    drive_handshake(&mut client, &mut server)?;
    Ok((
        server.peer_certificates().is_some(),
        server.handshake_kind().expect("handshake complete"),
    ))
}
