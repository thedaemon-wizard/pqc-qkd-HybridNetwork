//! Writes the ClientHello rustls 0.23.49 makes with rustls-graviola 0.4.6's provider, its default groups and rustls's
//! default key-share selector, as JSON on stdout, in tools/rustls-hello's form (checklist row 4.4g.49):
//! `[{"provider": "graviola", "client_hello": "<hex of the handshake message>"}]`.
//! The connection is never opened: rustls writes its first flight into a buffer, which is all the check needs.
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};

fn main() {
    let config = ClientConfig::builder_with_provider(Arc::new(rustls_graviola::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default protocol versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").expect("a valid name");
    let mut conn = ClientConnection::new(Arc::new(config), name).expect("a client connection");
    let mut records = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut records).expect("writing to a Vec does not fail");
    }
    // TLSPlaintext records: type (22 = handshake), legacy_record_version, length, fragment. The handshake messages
    // are the fragments joined; the first is the ClientHello (type 1, 24-bit length).
    let mut handshake = Vec::new();
    let mut at = 0;
    while at + 5 <= records.len() {
        assert_eq!(records[at], 22, "the first flight is handshake records only");
        let len = u16::from_be_bytes([records[at + 3], records[at + 4]]) as usize;
        handshake.extend_from_slice(&records[at + 5..at + 5 + len]);
        at += 5 + len;
    }
    assert_eq!(at, records.len(), "the records end where the last one says");
    assert_eq!(handshake[0], 1, "the first handshake message is a ClientHello");
    let len = ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    let hex: String = handshake[..4 + len].iter().map(|b| format!("{b:02x}")).collect();
    println!("[{{\"provider\": \"graviola\", \"client_hello\": \"{hex}\"}}]");
}
