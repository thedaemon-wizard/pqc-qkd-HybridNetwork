//! A TLS 1.3 server made with rustls 0.23.49 and rustls-graviola 0.4.6's provider alone, for the page's TLS code to
//! complete handshakes with (checklist row 4.4g.50): src/lib/tls/serverFlight.test.ts sends it a ClientHello for
//! X25519MLKEM768, the one hybrid graviola has, and checks its flight and its key log.
//!
//!     graviola-server PORT CERTFILE KEYFILE
//!
//! It listens on 127.0.0.1:PORT, serves TLS 1.3 only, with the certificate chain and key it is given (a self-signed ECDSA
//! P-256 test certificate the CI job makes with OpenSSL for the run: graviola signs with no ML-DSA), and writes its key
//! log where the SSLKEYLOGFILE variable points (rustls's KeyLogFile). Every key exchange, signature, AEAD and hash a
//! connection uses is graviola's. It prints its groups and "listening" once it accepts connections, then serves one
//! connection at a time, sending back the bytes it reads first, until it is stopped. CI-only: nothing of it is shipped.
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: graviola-server PORT CERTFILE KEYFILE");
        std::process::exit(2);
    }
    let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(&args[2])
        .expect("the certificate file")
        .map(|c| c.expect("a certificate"))
        .collect();
    let key = PrivateKeyDer::from_pem_file(&args[3]).expect("the key file");
    let provider = rustls_graviola::default_provider();
    let groups: Vec<String> = provider.kx_groups.iter().map(|g| format!("{:?}", g.name())).collect();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("the certificate and key");
    config.key_log = Arc::new(rustls::KeyLogFile::new());
    let config = Arc::new(config);
    let port: u16 = args[1].parse().expect("the port");
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("listen");
    println!("rustls 0.23.49, graviola 0.4.6 provider, groups {}, listening", groups.join(" "));
    for stream in listener.incoming() {
        let Ok(mut socket) = stream else { continue };
        let mut connection = rustls::ServerConnection::new(config.clone()).expect("a connection");
        let mut tls = rustls::Stream::new(&mut connection, &mut socket);
        let mut buffer = [0u8; 256];
        match tls.read(&mut buffer) {
            Ok(n) => {
                let _ = tls.write_all(&buffer[..n]);
                let group = tls.conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
                println!("handshake done, group {}", group.unwrap_or_default());
            }
            Err(e) => println!("connection ended: {e}"),
        }
    }
}
