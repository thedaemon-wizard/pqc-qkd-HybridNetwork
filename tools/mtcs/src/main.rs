//! mtcs 0.4.0 verifies /ca's Merkle Tree certificates (VERIFICATION_CHECKLIST row 4.4h.109).
//!
//! Usage: mtcs-agrees MTC_DIR
//!
//! MTC_DIR is what src/lib/pki/mtcExport.test.ts wrote (enterprise-pki/mtc). The relying party is configured as /ca's
//! is, from what the export holds: the CA certificate (ca.der, unsigned, RFC 9925) through `CaTrust::from_ca_certificate`,
//! which takes the CA cosigner's key and algorithm and the serial bounds from its Merkle Tree CA extension (section 5.5
//! of the draft; serials outside them revoked, section 7.5); the export's policy, "the CA and one of the two witnesses",
//! as a `CosignerGroup` of the two witnesses of cosigners.tsv with a threshold of one, beside the CA cosigner mtcs
//! always requires of a standalone certificate (section 7.3); the landmark subtrees /ca's relying party trusts
//! (trusted.tsv) through `trust_subtree`; and the time the certificates were written at (now.txt). Each certificate of cases.tsv is verified with
//! `verify_certificate`; one line is printed per case, "label<TAB>ok<TAB>kind" or "label<TAB>refused<TAB>error".
//! tools/mtcs/verify_agrees.py compares the lines with /ca's own verdicts. It opens no connection and reads no clock.

use mtcs::{
    CaTrust, CosignerGroup, CosignerInfo, SignatureAlgorithm, TrustAnchorId, TrustStore, TrustedSubtree, VerificationKind,
    verify_certificate,
};
use std::path::Path;

fn read(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name)).unwrap_or_else(|e| {
        eprintln!("{}: {e}", dir.join(name).display());
        std::process::exit(2)
    })
}

fn bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len() % 2 == 0, "hex of whole bytes");
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect()
}

fn hash32(hex: &str) -> [u8; 32] {
    bytes(hex).try_into().expect("a subtree hash is 32 bytes")
}

/// A DER TLV with a definite length (X.690 section 8.1.3).
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let len: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | len.len() as u8);
        out.extend(len);
    }
    out.extend_from_slice(content);
    out
}

/// The SubjectPublicKeyInfo of an ML-DSA public key (RFC 9881 section 4: the algorithm's OID, no parameters).
fn ml_dsa_spki(algorithm: SignatureAlgorithm, key: &[u8]) -> Vec<u8> {
    let last = match algorithm {
        SignatureAlgorithm::MlDsa44 => 0x11,
        SignatureAlgorithm::MlDsa65 => 0x12,
        SignatureAlgorithm::MlDsa87 => 0x13,
        other => panic!("the export's cosigners are ML-DSA, not {other:?}"),
    };
    let oid = tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last]);
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(key);
    tlv(0x30, &[tlv(0x30, &oid), tlv(0x03, &bit_string)].concat())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: mtcs-agrees MTC_DIR");
        std::process::exit(2);
    }
    let dir = Path::new(&args[1]);
    let mut ca = CaTrust::from_ca_certificate(&read(dir, "ca.der")).unwrap_or_else(|e| {
        eprintln!("the CA certificate: {e}");
        std::process::exit(2)
    });
    // cosigners.tsv: each cosigner's ID (the trust anchor ID's bytes) and public key, in hex, the CA's first.
    let algorithm = ca.ca_cosigner.algorithm;
    let cosigners = String::from_utf8(read(dir, "cosigners.tsv")).expect("UTF-8");
    let rows: Vec<Vec<&str>> = cosigners.lines().filter(|l| !l.is_empty()).map(|l| l.split('\t').collect()).collect();
    assert_eq!(rows.len(), 3, "the CA cosigner and two witnesses");
    assert_eq!(TrustAnchorId::from_binary(&bytes(rows[0][0])).expect("ID"), ca.ca_id, "the CA cosigner is the CA");
    let witnesses = rows[1..]
        .iter()
        .map(|r| CosignerInfo {
            id: TrustAnchorId::from_binary(&bytes(r[0])).expect("a witness's ID"),
            algorithm,
            spki_der: ml_dsa_spki(algorithm, &bytes(r[1])),
        })
        .collect();
    ca.require_group(CosignerGroup::new(witnesses, 1).expect("the group")).expect("the policy");
    let trusted = String::from_utf8(read(dir, "trusted.tsv")).expect("UTF-8");
    for line in trusted.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        ca.trust_subtree(TrustedSubtree {
            log_number: f[0].parse().expect("log number"),
            start: f[1].parse().expect("start"),
            end: f[2].parse().expect("end"),
            hash: hash32(f[3]),
        });
    }
    let mut store = TrustStore::new();
    store.add_ca(ca);
    let now: i64 = String::from_utf8(read(dir, "now.txt")).expect("UTF-8").trim().parse().expect("now.txt");
    let cases = String::from_utf8(read(dir, "cases.tsv")).expect("UTF-8");
    for line in cases.lines().filter(|l| !l.is_empty()) {
        let label = line.split('\t').next().expect("label");
        match verify_certificate(&store, &read(dir, &format!("{label}.der")), now) {
            Ok(v) => {
                let kind = match v.kind {
                    VerificationKind::Standalone => "standalone",
                    VerificationKind::LandmarkRelative => "landmark-relative",
                };
                println!("{label}\tok\t{kind}");
            }
            Err(e) => println!("{label}\trefused\t{}", e.to_string().replace('\t', " ")),
        }
    }
}
