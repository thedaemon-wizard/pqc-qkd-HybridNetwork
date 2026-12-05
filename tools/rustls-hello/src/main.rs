//! Writes the ClientHello rustls makes with each provider's default groups, as JSON on stdout:
//! `[{"provider": "...", "client_hello": "<hex of the handshake message>"}, ...]`.
//! The connection is never opened: rustls writes its first flight into a buffer, which is all the check needs.
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};

fn client_hello(provider: CryptoProvider) -> Vec<u8> {
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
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
    handshake[..4 + len].to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let hellos = [
        ("aws-lc-rs", client_hello(rustls::crypto::aws_lc_rs::default_provider())),
        // rustls 0.23.48 deprecates the ring provider ("no support for post-quantum algorithms"); its defaults are
        // still what groupChoice.ts models, so the check reads them.
        #[allow(deprecated)]
        ("ring", client_hello(rustls::crypto::ring::default_provider())),
    ];
    let items: Vec<String> = hellos
        .iter()
        .map(|(p, ch)| format!("{{\"provider\": \"{p}\", \"client_hello\": \"{}\"}}", hex(ch)))
        .collect();
    println!("[{}]", items.join(", "));
}
