//! Writes the ClientHello rustls makes with each provider's default groups, and one with the aws-lc-rs provider's
//! default groups and a key-share selector of this tool's, as JSON on stdout:
//! `[{"provider": "...", "client_hello": "<hex of the handshake message>"}, ...]`.
//! The connection is never opened: rustls writes its first flight into a buffer, which is all the check needs.
use std::sync::Arc;

use rustls::client::{KeyShareSelection, KeyShareSelector};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore};

/// Selects X25519MLKEM768 and X25519, the two key shares rustls 0.23.48's client sent by default: from 0.23.49 the
/// default selector, `PostQuantumAndClassical`, takes the most preferred post-quantum group and the most preferred
/// classical one, which with the aws-lc-rs provider's defaults is P-384. rustls takes the X25519 share from the
/// hybrid's when both are selected and the hybrid comes first (`KeyShareSelector`, `rustls/src/client/client_conn.rs`;
/// `KeyShares::initial`, `rustls/src/client/tls13.rs`).
#[derive(Debug)]
struct HybridAndX25519;

impl KeyShareSelector for HybridAndX25519 {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        let mut selection = KeyShareSelection::new();
        for name in [NamedGroup::X25519MLKEM768, NamedGroup::X25519] {
            if let Some(index) = supported.iter().position(|group| group.name() == name) {
                selection.insert(index);
            }
        }
        selection
    }
}

fn client_hello(provider: CryptoProvider, selector: Option<&'static dyn KeyShareSelector>) -> Vec<u8> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default protocol versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    if let Some(selector) = selector {
        config.kx_selector = selector;
    }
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
        ("aws-lc-rs", client_hello(rustls::crypto::aws_lc_rs::default_provider(), None)),
        // rustls deprecates the ring provider from 0.23.48 ("no support for post-quantum algorithms"); its defaults
        // are still what groupChoice.ts models, so the check reads them.
        #[allow(deprecated)]
        ("ring", client_hello(rustls::crypto::ring::default_provider(), None)),
        (
            "aws-lc-rs-hybrid-and-x25519",
            client_hello(rustls::crypto::aws_lc_rs::default_provider(), Some(&HybridAndX25519)),
        ),
    ];
    let items: Vec<String> = hellos
        .iter()
        .map(|(p, ch)| format!("{{\"provider\": \"{p}\", \"client_hello\": \"{}\"}}", hex(ch)))
        .collect();
    println!("[{}]", items.join(", "));
}
