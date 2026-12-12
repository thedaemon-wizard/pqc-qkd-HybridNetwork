//! rustls-webpki 0.103.17 and rcgen 0.14.12 against /ca's ML-DSA certificates (RFC 9881), both ways: the checker of
//! VERIFICATION_CHECKLIST row 4.4h.96, run by the CI job tls-demo. Nothing of it is shipped.
//!
//!     webpki-rcgen check <PKI_EXPORT_DIR>/enterprise-pki <DERIVED_OUT>
//!     webpki-rcgen make <OUT> <PKI_EXPORT_DIR>/enterprise-pki
//!
//! The directory is the enterprise-pki/ that services/webui-frontend/src/lib/pki/enterprisePkiExport.test.ts writes
//! with PKI_EXPORT_DIR set: cases.tsv and hierarchies/ (/ca's hierarchies), rfc9881/ (RFC 9881 Appendix C).
//!
//! `check` is the direction webpki reads /ca's. For each of the eleven hierarchies of cases.tsv whose four tiers are
//! ML-DSA alone: webpki's path validation (EndEntityCert::verify_for_usage with every verification algorithm its
//! aws-lc-rs provider has, the root as the trust anchor, the intermediate and issuing CAs as the intermediates, and the
//! end entity's revocation from the issuing CA's CRL, an unknown status refused and nextUpdate enforced) a minute after
//! the hierarchy was made, whose verdict must be the one EXPECTED pins for its breakage. A hierarchy with a composite
//! of RFC 10073 at some tier webpki must refuse: it has no composite ML-DSA. Then four ways of breaking the good
//! hierarchy that /ca's own breakages do not cover, each written to DERIVED_OUT for /ca's checks to read the same
//! bytes (webpkiRcgenInterop.test.ts): the end entity checked after its notAfter and before its notBefore, offered with
//! the CAs of another of /ca's hierarchies (the same names, other keys), and with a byte of its signature changed. The
//! control: without ML-DSA among its algorithms webpki must refuse the good hierarchy. Last, rcgen reads /ca's
//! requests as a CA answering them would (CertificateSigningRequestParams::from_der), and webpki's own ML-DSA
//! verification algorithms check the same requests' signatures.
//!
//! `make` is the direction /ca reads what rcgen makes, written to OUT for webpkiRcgenInterop.test.ts: an ML-DSA
//! hierarchy of /ca's shape (as tools/enterprise-pki/pyca_hierarchy.py makes pyca's), each tier but the root with the
//! PKCS#10 request rcgen writes for it, two CRLs of the issuing CA, and each tier's private key as rcgen serializes it
//! (PKCS#8, which /ca reads as RFC 9881 section 6 has it); webpki validates that hierarchy too. Then RFC 9881 Appendix
//! C: rcgen takes each of C.1's nine keys (three sets, three forms) and, as the issuer that the set's C.3 certificate
//! names, issues an end entity, which webpki validates with the C.3 certificate as its trust anchor; webpki verifies
//! each C.3 certificate's own signature (EndEntityCert::verify_signature); and rcgen is given C.4's three keys that are
//! wrong on purpose. rcgen has no composite ML-DSA either (its SignatureAlgorithm list), so it makes none.
//!
//! Each command prints one line per case, then the summary lines CI pins; it exits 1 on any disagreement.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pki_types::pem::PemObject;
use pki_types::{
    alg_id, CertificateDer, CertificateRevocationListDer, CertificateSigningRequestDer, SignatureVerificationAlgorithm,
    UnixTime,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason,
    RevokedCertParams, SerialNumber, SignatureAlgorithm,
};
use time::OffsetDateTime;
use webpki::{
    BorrowedCertRevocationList, CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage, RevocationCheckDepth,
    RevocationOptionsBuilder, UnknownStatusPolicy,
};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer;

const TIERS: [&str; 4] = ["root", "intermediate", "issuing", "end-entity"];
const ML_DSA_SETS: [&str; 3] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

/// What webpki says of each breakage of cases.tsv, as the first run found it (2026-12-12), and how it stands to /ca's
/// verdict. Of RFC 5280 section 6.1.4 it applies (k), a CA, and (l) and (m), the path length; (n), keyCertSign, it does
/// not: its own comment (src/verify_cert.rs, check_issuer_independent_properties) reads "For cert validation, we
/// ignore the KeyUsage extension. For CA certificates, BasicConstraints.cA makes KeyUsage redundant." An end entity
/// that outlives its issuer breaks a CA practice, not a rule of RFC 5280, and a CRL number that does not increase only
/// a relying party that remembers the last one can tell, so webpki passes both, as Bouncy Castle, pyca and NSS do. The
/// end entity's revocation it reads from the CRL as RFC 5280 section 6.3.3 does, in the order of src/crl/mod.rs: the
/// signature under the issuing CA's key, nextUpdate (enforced here; webpki's default ignores it), cRLSign in the
/// issuing CA's keyUsage, then the serial.
const EXPECTED: [(&str, &str, Stand); 11] = [
    ("-", "ok", Stand::Valid),
    ("request-signature", "no end entity", Stand::NoEndEntity),
    ("intermediate-not-ca", "EndEntityUsedAsCa", Stand::Refused),
    ("path-length", "PathLenConstraintViolated", Stand::Refused),
    ("beyond-issuer", "ok", Stand::Valid),
    ("no-cert-sign", "ok", Stand::Differs),
    ("revoked", "CertRevoked", Stand::Refused),
    ("stale-crl", "CrlExpired", Stand::Refused),
    ("crl-other-key", "InvalidCrlSignatureForPublicKey", Stand::Refused),
    ("crl-number", "ok", Stand::Valid),
    ("no-crl-sign", "IssuerNotCrlSigner", Stand::Refused),
];

#[derive(Clone, Copy, PartialEq)]
enum Stand {
    /// webpki finds it valid, as Bouncy Castle, pyca and NSS do: the good one, and the two where /ca names a CA
    /// practice or a number only a relying party that remembers the last one can tell.
    Valid,
    /// webpki refuses it for the reason /ca names.
    Refused,
    /// webpki passes what /ca refuses: a known difference.
    Differs,
    /// /ca refused the end entity's request, so there is no end entity to validate.
    NoEndEntity,
}

/// The breakages of the good hierarchy this checker makes, and what webpki must say of each.
const DERIVED: [(&str, &str); 4] = [
    ("expired", "CertExpired"),
    ("not-yet-valid", "CertNotValidYet"),
    ("other-issuer-key", "InvalidSignatureForPublicKey"),
    ("changed-signature", "InvalidSignatureForPublicKey"),
];

struct Report {
    problems: usize,
}

impl Report {
    fn fail(&mut self, label: &str, what: impl AsRef<str>) {
        self.problems += 1;
        println!("FAIL {label}: {}", what.as_ref());
    }
}

/// The variant of an error, without what it carries ("CertExpired" for `CertExpired { .. }`).
fn short<E: std::fmt::Debug>(e: &E) -> String {
    let s = format!("{e:?}");
    s.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or("").to_string()
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn at_ms(ms: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_millis(ms))
}

fn read_cert(path: &Path) -> Option<CertificateDer<'static>> {
    path.exists()
        .then(|| CertificateDer::from_pem_file(path).unwrap_or_else(|e| panic!("{}: {e:?}", path.display())))
}

fn write(path: &Path, contents: impl AsRef<[u8]>) {
    fs::write(path, contents).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
}

fn pem_file(path: &Path, label: &str, der: &[u8]) {
    write(path, pem::encode(&pem::Pem::new(label, der.to_vec())));
}

/// webpki's verdict on the path from `ee` to `root` through `intermediates`, at `time`, with the end entity's
/// revocation read from `crl` if one is given.
fn validate(
    algs: &[&dyn SignatureVerificationAlgorithm],
    root: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    ee: &CertificateDer<'_>,
    crl: Option<&[u8]>,
    time: UnixTime,
) -> String {
    let ee = match EndEntityCert::try_from(ee) {
        Ok(ee) => ee,
        Err(e) => return format!("end entity not read: {}", short(&e)),
    };
    let anchor = match webpki::anchor_from_trusted_cert(root) {
        Ok(a) => a,
        Err(e) => return format!("trust anchor not read: {}", short(&e)),
    };
    let list = match crl.map(BorrowedCertRevocationList::from_der).transpose() {
        Ok(l) => l.map(CertRevocationList::from),
        Err(e) => return format!("CRL not read: {}", short(&e)),
    };
    let lists: Vec<&CertRevocationList<'_>> = list.iter().collect();
    let revocation = (!lists.is_empty()).then(|| {
        RevocationOptionsBuilder::new(&lists)
            .expect("one CRL")
            .with_depth(RevocationCheckDepth::EndEntity)
            .with_status_policy(UnknownStatusPolicy::Deny)
            .with_expiration_policy(ExpirationPolicy::Enforce)
            .build()
    });
    match ee.verify_for_usage(algs, &[anchor], intermediates, time, KeyUsage::server_auth(), revocation, None) {
        Ok(_) => "ok".to_string(),
        Err(e) => short(&e),
    }
}

/// webpki's ML-DSA verification algorithm for id-ml-dsa-44, -65 or -87 (RFC 9881 section 2).
fn ml_dsa_by_oid(oid: &str) -> Option<&'static dyn SignatureVerificationAlgorithm> {
    match oid {
        "2.16.840.1.101.3.4.3.17" => Some(webpki::aws_lc_rs::ML_DSA_44),
        "2.16.840.1.101.3.4.3.18" => Some(webpki::aws_lc_rs::ML_DSA_65),
        "2.16.840.1.101.3.4.3.19" => Some(webpki::aws_lc_rs::ML_DSA_87),
        _ => None,
    }
}

fn check(pki: &Path, derived_out: &Path) -> ExitCode {
    let mut r = Report { problems: 0 };
    let expected: BTreeMap<&str, (&str, Stand)> = EXPECTED.iter().map(|(b, v, s)| (*b, (*v, *s))).collect();
    let rows: Vec<Vec<String>> = fs::read_to_string(pki.join("cases.tsv"))
        .expect("cases.tsv")
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect();
    let all = webpki::ALL_VERIFICATION_ALGS;
    let (mut checked, mut valid, mut refused, mut differs, mut no_ee) = (0, 0, 0, 0, 0);
    let mut composites: BTreeMap<String, usize> = BTreeMap::new();
    let mut requests: BTreeMap<String, usize> = BTreeMap::new();
    let (mut request_sigs_ok, mut request_sigs_bad) = (Vec::new(), Vec::new());
    let mut good: Option<(Vec<CertificateDer<'static>>, u64)> = None;
    let mut other: Option<Vec<CertificateDer<'static>>> = None;
    for row in &rows {
        let [label, broken, _tier, made, algs] = row.as_slice() else { panic!("a row of cases.tsv: {row:?}") };
        let made: u64 = made.parse().expect("the time a hierarchy was made");
        let at = at_ms(made + 60_000);
        let stem = pki.join("hierarchies").join(label);
        let file = |i: usize, suffix: &str| PathBuf::from(format!("{}-{i}-{}{suffix}.pem", stem.display(), TIERS[i]));
        let certs: Vec<Option<CertificateDer<'static>>> = (0..4).map(|i| read_cert(&file(i, ""))).collect();
        if !algs.split(',').all(|a| ML_DSA_SETS.contains(&a)) {
            // A composite of RFC 10073 at some tier: webpki has none, so it must refuse the path.
            if let [Some(root), Some(int), Some(iss), Some(ee)] = certs.as_slice() {
                let said = validate(all, root, &[int.clone(), iss.clone()], ee, None, at);
                println!("{label} (composites): {said}");
                *composites.entry(said).or_default() += 1;
            }
            continue;
        }
        checked += 1;
        // rcgen reads each request as a CA answering it would; webpki's ML-DSA verifiers check its signature.
        for i in 1..4 {
            let der = CertificateSigningRequestDer::from_pem_file(file(i, "-request")).expect("a request");
            let said = match CertificateSigningRequestParams::from_der(&der) {
                Ok(_) => "read".to_string(),
                Err(e) => short(&e),
            };
            *requests.entry(said).or_default() += 1;
            let (_, csr) = X509CertificationRequest::from_der(der.as_ref()).expect("x509-parser reads the request");
            let alg = ml_dsa_by_oid(&csr.signature_algorithm.algorithm.to_id_string()).expect("an ML-DSA request");
            let info = &csr.certification_request_info;
            let name = format!("{label} {}", TIERS[i]);
            match alg.verify_signature(&info.subject_pki.subject_public_key.data, info.raw, &csr.signature_value.data) {
                Ok(()) => request_sigs_ok.push(name),
                Err(_) => request_sigs_bad.push(name),
            }
        }
        let Some(&(want, stand)) = expected.get(broken.as_str()) else {
            r.fail(label, format!("a breakage this checker does not know: {broken}"));
            continue;
        };
        let said = match certs.as_slice() {
            [Some(root), Some(int), Some(iss), Some(ee)] => {
                let crl = fs::read(format!("{}-crl.pem", stem.display()))
                    .ok()
                    .map(|p| CertificateRevocationListDer::from_pem_slice(&p).expect("a CRL").as_ref().to_vec());
                if label == "ml-dsa-good" {
                    good = Some((vec![root.clone(), int.clone(), iss.clone(), ee.clone()], made));
                }
                if label == "ml-dsa-crl-number" {
                    other = Some(vec![root.clone(), int.clone(), iss.clone()]);
                }
                validate(all, root, &[int.clone(), iss.clone()], ee, crl.as_deref(), at)
            }
            [_, _, _, None] => "no end entity".to_string(),
            _ => "a tier is missing".to_string(),
        };
        println!("{label}: {said}");
        if said != want {
            r.fail(label, format!("webpki says {said:?}, pinned is {want:?}"));
            continue;
        }
        match stand {
            Stand::Valid => valid += 1,
            Stand::Refused => refused += 1,
            Stand::Differs => differs += 1,
            Stand::NoEndEntity => no_ee += 1,
        }
    }
    let (Some((chain, made)), Some(other)) = (good, other) else {
        r.fail("cases.tsv", "no ml-dsa-good, or no ml-dsa-crl-number to take the other CAs from");
        return ExitCode::FAILURE;
    };

    // Four ways of breaking the good hierarchy, each written out for /ca's checks to read.
    fs::create_dir_all(derived_out).expect("the derived directory");
    let (_, ee) = x509_parser::parse_x509_certificate(chain[3].as_ref()).expect("x509-parser reads the end entity");
    let not_before = ee.validity().not_before.timestamp() as u64 * 1000;
    let not_after = ee.validity().not_after.timestamp() as u64 * 1000;
    let mut changed = chain[3].as_ref().to_vec();
    let n = changed.len();
    changed[n - 2] ^= 0x01; // within the signature, which ends the certificate
    let changed = CertificateDer::from(changed);
    let in_time = made + 60_000;
    let cases: [[&CertificateDer<'_>; 4]; 4] = [
        [&chain[0], &chain[1], &chain[2], &chain[3]],
        [&chain[0], &chain[1], &chain[2], &chain[3]],
        [&other[0], &other[1], &other[2], &chain[3]],
        [&chain[0], &chain[1], &chain[2], &changed],
    ];
    let times = [not_after + 1000, not_before - 1000, in_time, in_time];
    let mut tsv = String::new();
    let mut derived_ok = 0;
    for (((name, want), path), time) in DERIVED.iter().zip(&cases).zip(times) {
        let said = validate(all, path[0], &[path[1].clone(), path[2].clone()], path[3], None, at_ms(time));
        println!("derived {name}: {said}");
        if said == *want {
            derived_ok += 1;
        } else {
            r.fail(&format!("derived {name}"), format!("webpki says {said:?}, pinned is {want:?}"));
        }
        for (i, c) in path.iter().enumerate() {
            pem_file(&derived_out.join(format!("{name}-{i}-{}.pem", TIERS[i])), "CERTIFICATE", c.as_ref());
        }
        tsv.push_str(&format!("{name}\t{time}\t{said}\n"));
    }
    write(&derived_out.join("cases.tsv"), tsv);

    // The control: the good hierarchy, with every algorithm but ML-DSA.
    let no_ml_dsa: Vec<&dyn SignatureVerificationAlgorithm> = all
        .iter()
        .copied()
        .filter(|a| ![alg_id::ML_DSA_44, alg_id::ML_DSA_65, alg_id::ML_DSA_87].contains(&a.public_key_alg_id()))
        .collect();
    let intermediates = [chain[1].clone(), chain[2].clone()];
    let control = validate(&no_ml_dsa, &chain[0], &intermediates, &chain[3], None, at_ms(in_time));
    println!("control, no ML-DSA among {} algorithms: {control}", no_ml_dsa.len());
    if all.len() - no_ml_dsa.len() != 3 || control != "UnsupportedSignatureAlgorithmContext" {
        r.fail("control", format!("{} of {} algorithms taken out, webpki says {control:?}",
                                  all.len() - no_ml_dsa.len(), all.len()));
    }

    // rcgen 0.14.12's CertificateSigningRequestParams::from_der parses a request with x509-parser and has it verify
    // the signature first: x509-parser 0.18.1's verify_signature (src/verify.rs) knows RSA, ECDSA and Ed25519 and
    // nothing else, so every ML-DSA request is InvalidCertificationRequestSignature. Were it to verify, rcgen would
    // then look the algorithm up with SignatureAlgorithm::from_oid, whose list on the 0.14 branch has no ML-DSA either;
    // its main branch has (rustls/rcgen#459, merged 2026-12-08, after 0.14.12). webpki's own ML-DSA algorithms show
    // the requests are good.
    let total_requests: usize = requests.values().sum();
    println!("requests: rcgen {requests:?}; webpki's verifiers: {} verify, {} do not ({})",
             request_sigs_ok.len(), request_sigs_bad.len(), request_sigs_bad.join(", "));
    if requests.len() != 1 || !requests.contains_key("InvalidCertificationRequestSignature") {
        r.fail("requests", format!("rcgen read them as {requests:?}"));
    }
    if request_sigs_bad != ["ml-dsa-request-signature end-entity"] {
        r.fail("requests", format!("webpki's verifiers refuse {request_sigs_bad:?}"));
    }
    let composite_count: usize = composites.values().sum();
    if composite_count == 0 || composites.keys().ne(["UnsupportedSignatureAlgorithmContext"].iter()) {
        r.fail("composites", format!("webpki says of the hierarchies with a composite {composites:?}"));
    }
    if r.problems > 0 {
        return ExitCode::FAILURE;
    }
    println!("rustls-webpki 0.103.17 agrees with /ca on {checked} ML-DSA hierarchies: {valid} paths valid with the \
              issuing CA's CRL, {refused} broken ones refused for the reason /ca names, {no_ee} without an end entity; \
              {differs} passed that /ca refuses (the issuing CA without keyCertSign)");
    println!("rustls-webpki 0.103.17 has no composite ML-DSA (RFC 10073): it refuses the {} with a composite it was \
              given (UnsupportedSignatureAlgorithmContext); composites stay with Bouncy Castle and the LAMPS reference \
              code", count(composite_count, "hierarchy", "hierarchies"));
    println!("rustls-webpki 0.103.17 refuses the {derived_ok} breakages of the good hierarchy as pinned, and the good \
              hierarchy without ML-DSA among its algorithms");
    println!("rcgen 0.14.12 reads none of /ca's {total_requests} ML-DSA requests \
              (InvalidCertificationRequestSignature: x509-parser 0.18.1 verifies no ML-DSA); webpki's ML-DSA verifiers \
              find {} verify and the one /ca broke does not", request_sigs_ok.len());
    ExitCode::SUCCESS
}

fn now() -> OffsetDateTime {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs() as i64;
    OffsetDateTime::from_unix_timestamp(secs).expect("a time")
}

fn name(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn.push(DnType::OrganizationName, "PQC-QKD Hybrid PoC lab, made by rcgen");
    dn
}

fn ml_dsa(set: &str) -> &'static SignatureAlgorithm {
    match set {
        "ML-DSA-44" => &rcgen::PKCS_ML_DSA_44,
        "ML-DSA-65" => &rcgen::PKCS_ML_DSA_65,
        "ML-DSA-87" => &rcgen::PKCS_ML_DSA_87,
        _ => panic!("not an ML-DSA set: {set}"),
    }
}

fn set_of(alg: &SignatureAlgorithm) -> &'static str {
    ML_DSA_SETS.into_iter().find(|s| ml_dsa(s) == alg).unwrap_or("not ML-DSA")
}

/// What a tier of /ca's shape carries: basicConstraints with its pathLen (critical; cA FALSE in the end entity) and
/// keyUsage (critical), as rcgen writes them, and the subject and authority key identifiers (RFC 7093 method 1,
/// rcgen's default).
fn tier_params(cn: &str, days: i64, start: OffsetDateTime, ca: Option<BasicConstraints>) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = name(cn);
    p.not_before = start;
    p.not_after = start + time::Duration::days(days);
    p.is_ca = match ca {
        Some(bc) => IsCa::Ca(bc),
        None => IsCa::ExplicitNoCa,
    };
    p.key_usages = match ca {
        Some(_) => vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign],
        None => vec![KeyUsagePurpose::DigitalSignature],
    };
    p.use_authority_key_identifier_extension = true;
    p.key_identifier_method = KeyIdMethod::Sha256;
    p
}

fn make(out: &Path, pki: &Path) -> ExitCode {
    let mut r = Report { problems: 0 };
    fs::create_dir_all(out.join("rfc9881")).expect("the output directory");
    let now = now();
    let start = now - time::Duration::minutes(1);
    let at = UnixTime::since_unix_epoch(Duration::from_secs((now.unix_timestamp() + 60) as u64));
    let all = webpki::ALL_VERIFICATION_ALGS;

    // The hierarchy: root ML-DSA-87, intermediate ML-DSA-65 (pathLen 1), issuing ML-DSA-65 (pathLen 0), end entity
    // ML-DSA-44, each validity inside its issuer's (a year, nine months, six months, a month), from a minute ago.
    let tiers = [
        ("0-root", "Lab root CA (simulated)", "ML-DSA-87", 365, Some(BasicConstraints::Unconstrained)),
        ("1-intermediate", "Lab intermediate CA (simulated)", "ML-DSA-65", 270, Some(BasicConstraints::Constrained(1))),
        ("2-issuing", "Lab issuing CA (simulated)", "ML-DSA-65", 180, Some(BasicConstraints::Constrained(0))),
        ("3-end-entity", "Lab end entity (simulated)", "ML-DSA-44", 30, None),
    ];
    let mut issuers: Vec<Issuer<'static, KeyPair>> = Vec::new();
    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for (i, (file, cn, set, days, ca)) in tiers.into_iter().enumerate() {
        let key = KeyPair::generate_for(ml_dsa(set)).expect("an ML-DSA key");
        write(&out.join(format!("{file}-key.der")), key.serialize_der());
        let params = tier_params(cn, days, start, ca);
        let cert = if i == 0 {
            params.self_signed(&key).expect("the root")
        } else {
            // The request carries the subject alone, as /ca's own tiers ask. The issuer signs from the same subject
            // and key, as rcgen 0.14.12 cannot read an ML-DSA request (see `check`).
            let mut asked = CertificateParams::default();
            asked.distinguished_name = name(cn);
            let request = asked.serialize_request(&key).expect("a request");
            write(&out.join(format!("{file}-request.pem")), request.pem().expect("PEM"));
            params.signed_by(&key, &issuers[i - 1]).expect("a certificate")
        };
        write(&out.join(format!("{file}.pem")), cert.pem());
        certs.push(cert.der().clone());
        issuers.push(Issuer::new(params, key));
    }
    let (_, ee) = x509_parser::parse_x509_certificate(certs[3].as_ref()).expect("the end entity");
    let ee_serial = SerialNumber::from_slice(ee.raw_serial());
    let mut crls = Vec::new();
    for (number, file, listed) in [(1u8, "crl-empty", false), (2, "crl-revoked", true)] {
        let revoked = RevokedCertParams {
            serial_number: ee_serial.clone(),
            revocation_time: now,
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        };
        let params = CertificateRevocationListParams {
            this_update: now,
            next_update: now + time::Duration::days(7),
            crl_number: SerialNumber::from_slice(&[number]),
            issuing_distribution_point: None,
            revoked_certs: if listed { vec![revoked] } else { vec![] },
            key_identifier_method: KeyIdMethod::Sha256,
        };
        let crl = params.signed_by(&issuers[2]).expect("a CRL");
        write(&out.join(format!("{file}.pem")), crl.pem().expect("PEM"));
        crls.push(crl.der().as_ref().to_vec());
    }
    let mut hierarchy = Vec::new();
    for (crl, want) in [(&crls[0], "ok"), (&crls[1], "CertRevoked")] {
        let said = validate(all, &certs[0], &[certs[1].clone(), certs[2].clone()], &certs[3], Some(crl), at);
        if said != want {
            r.fail("rcgen's hierarchy", format!("with its CRL webpki says {said:?}, not {want:?}"));
        }
        hierarchy.push(said);
    }
    println!("rcgen's hierarchy, webpki with its empty CRL: {}; with the CRL listing the end entity: {}",
             hierarchy[0], hierarchy[1]);

    // RFC 9881 Appendix C. The end entity rcgen issues under each C.3 certificate with the set's C.1 key carries a
    // fresh ML-DSA-44 key of its own.
    let rfc = pki.join("rfc9881");
    let (mut issued, mut self_signed) = (0, 0);
    for set in ML_DSA_SETS {
        let ca_der = CertificateDer::from(fs::read(rfc.join(format!("{set}-certificate.der"))).expect("C.3"));
        let public = fs::read(rfc.join(format!("{set}-public.der"))).expect("C.2");
        let (_, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(&public).expect("C.2 is an SPKI");
        let c2_key: &[u8] = spki.subject_public_key.data.as_ref();
        let (_, ca) = x509_parser::parse_x509_certificate(ca_der.as_ref()).expect("C.3 is a certificate");
        let alg = ml_dsa_by_oid(&ca.signature_algorithm.algorithm.to_id_string()).expect("an ML-DSA certificate");
        let own = EndEntityCert::try_from(&ca_der).map_err(|e| short(&e)).and_then(|c| {
            c.verify_signature(alg, ca.tbs_certificate.as_ref(), &ca.signature_value.data).map_err(|e| short(&e))
        });
        println!("RFC 9881 C.3 {set}: its own signature under webpki: {}", own.clone().err().unwrap_or("ok".into()));
        match own {
            Ok(()) => self_signed += 1,
            Err(_) => r.fail(&format!("C.3 {set}"), "webpki does not verify its signature"),
        }
        for form in ["seed", "expanded", "both"] {
            let label = format!("C.1 {set} {form}");
            let key = match KeyPair::try_from(fs::read(rfc.join(format!("{set}-{form}.der"))).expect("C.1")) {
                Ok(k) => k,
                Err(e) => {
                    r.fail(&label, format!("rcgen does not take it: {}", short(&e)));
                    continue;
                }
            };
            let read_as = set_of(key.algorithm());
            let same_key = key.public_key_raw() == c2_key;
            if read_as != set || !same_key {
                r.fail(&label, format!("rcgen reads it as {read_as}, C.2's public key: {same_key}"));
                continue;
            }
            let issuer = Issuer::from_ca_cert_der(&ca_der, key).expect("rcgen takes C.3 as the issuer");
            let ee_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_44).expect("an end entity key");
            let cn = format!("Lab end entity under RFC 9881's {set} example (simulated)");
            let ee = tier_params(&cn, 30, start, None).signed_by(&ee_key, &issuer).expect("an end entity");
            write(&out.join("rfc9881").join(format!("{set}-{form}-end-entity.pem")), ee.pem());
            let said = validate(all, &ca_der, &[], ee.der(), None, at);
            println!("{label}: rcgen takes it as {read_as} with C.2's public key; its end entity under C.3: {said}");
            if said == "ok" {
                issued += 1;
            } else {
                r.fail(&label, format!("webpki says {said:?} of the end entity"));
            }
        }
    }
    // C.4: 1, both forms, the seed and the expanded key disagreeing; 2, an expanded key whose tr is not H(pk); 3, one
    // whose t0 is not the low bits of A*s1 + s2. /ca refuses all three (mldsaKeys.test.ts), and so must rcgen (aws-lc
    // validates the expanded key it parses).
    let mut wrong = Vec::new();
    for i in 1..=3 {
        let said = match KeyPair::try_from(fs::read(rfc.join(format!("inconsistent-{i}.der"))).expect("C.4")) {
            Ok(k) => format!("taken as {}", set_of(k.algorithm())),
            Err(e) => format!("refused ({})", short(&e)),
        };
        println!("RFC 9881 C.4 key {i}: rcgen {said}");
        if !said.starts_with("refused") {
            r.fail(&format!("C.4 key {i}"), format!("rcgen {said}"));
        }
        wrong.push(said);
    }
    if r.problems > 0 {
        return ExitCode::FAILURE;
    }
    println!("rcgen 0.14.12 made an ML-DSA hierarchy of /ca's shape, three requests, two CRLs of its issuing CA and \
              four PKCS#8 keys; rustls-webpki 0.103.17 validates it and refuses the end entity the second CRL lists");
    println!("rcgen 0.14.12 takes RFC 9881's {issued} C.1 keys, every set in its three forms, with C.2's public keys, \
              and issues an end entity under each set's C.3 certificate that rustls-webpki 0.103.17 validates; webpki \
              verifies the {self_signed} C.3 signatures");
    println!("rcgen 0.14.12 refuses RFC 9881's three C.4 keys, as /ca does: {}", wrong.join(", "));
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [_, "check", pki, derived] => check(Path::new(pki), Path::new(derived)),
        [_, "make", out, pki] => make(Path::new(out), Path::new(pki)),
        _ => {
            eprintln!("usage: webpki-rcgen check <PKI_EXPORT_DIR>/enterprise-pki <DERIVED_OUT>");
            eprintln!("       webpki-rcgen make <OUT> <PKI_EXPORT_DIR>/enterprise-pki");
            ExitCode::from(2)
        }
    }
}
