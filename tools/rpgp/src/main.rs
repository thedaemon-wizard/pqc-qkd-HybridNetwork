//! The OpenPGP lab's objects (RFC 9980 on RFC 9580's version 6 keys) read by rPGP 0.22.0 (rpgp/rpgp at its v0.22.0
//! commit, submodules/rpgp, built from source with its `pqc` feature), and rPGP's own made for the lab to read:
//! checklist row 4.4i.9. Run as `rpgp-agrees <PGP_EXPORT_DIR>/pgp <out-dir>`, after src/lib/pgp/pgpExport.test.ts
//! wrote the first directory.
//!
//! It checks, each with rPGP's own code:
//!   each certificate   Alice's, Bob's and Carol's: a version 6 primary key of algorithm 30 and one subkey of 35, with
//!                      the fingerprints the page gave, one direct key and one subkey binding signature, both verifying;
//!   the secret keys    Alice's and Bob's: the keys of their certificates, unencrypted, their bindings verifying;
//!   the message        one version 6 PKESK of algorithm 35 naming Bob's subkey; the session key Bob's subkey unwraps
//!                      is the one the page used, and that session key alone decrypts the message; Bob decrypts it to
//!                      the text, one-pass signed, Alice's signature verifying and Carol's key not; Alice's key cannot;
//!   the detached       Alice's signature over the text verifies, and not with Carol's key or over another text;
//!   each broken file   a message the page broke is refused, where the page's own read stops (the session key or
//!                      the data), and a detached signature the page broke does not verify.
//! Then it makes a key of its own (version 6, ML-DSA-65+Ed25519 with an ML-KEM-768+X25519 subkey), a message encrypted
//! to the page's Bob and signed with that key (a version 2 SEIPD, AES-256 and OCB), which it first reads back itself
//! with the page's Bob, and a detached text signature, for src/lib/pgp/pgpFromRpgp.test.ts to read. Exit status 1 if
//! any check fails.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pgp::composed::{
    ArmorOptions, Deserializable, DetachedSignature, EncryptionCaps, Esk, KeyType, Message, MessageBuilder,
    PlainSessionKey, RawSessionKey, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{DecryptionKey, EskType, KeyDetails, KeyVersion, Password, PkeskVersion};

struct Checks {
    run: usize,
    failed: usize,
}

impl Checks {
    fn check(&mut self, ok: bool, what: impl AsRef<str>) {
        self.run += 1;
        if ok {
            println!("ok   {}", what.as_ref());
        } else {
            println!("FAIL {}", what.as_ref());
            self.failed += 1;
        }
    }
}

type Res<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn certificate(path: &Path) -> Res<SignedPublicKey> {
    SignedPublicKey::from_armor_file(path).map(|(k, _)| k).map_err(err)
}

fn secret_key(path: &Path) -> Res<SignedSecretKey> {
    SignedSecretKey::from_armor_file(path).map(|(k, _)| k).map_err(err)
}

fn detached(path: &Path) -> Res<DetachedSignature> {
    DetachedSignature::from_armor_file(path).map(|(s, _)| s).map_err(err)
}

fn message(path: &Path) -> Res<Message<'static>> {
    Message::from_armor_file(path).map(|(m, _)| m).map_err(err)
}

/// The session key `bob`'s subkey unwraps from the message's first PKESK, or why it does not.
fn unwrap_session_key(path: &Path, bob: &SignedSecretKey) -> Res<Vec<u8>> {
    let Message::Encrypted { esk, .. } = message(path)? else {
        return Err("not an encrypted message".into());
    };
    let Some(Esk::PublicKeyEncryptedSessionKey(pkesk)) = esk.first() else {
        return Err("no PKESK".into());
    };
    let sub = bob.secret_subkeys.first().ok_or("Bob's key has no subkey")?;
    match &sub.key.decrypt(&Password::empty(), pkesk.values().map_err(err)?, EskType::V6) {
        Ok(Ok(PlainSessionKey::V6 { key })) => Ok(key.as_ref().to_vec()),
        Ok(Ok(other)) => Err(format!("not a version 6 session key: {other:?}")),
        Ok(Err(e)) | Err(e) => Err(err(e)),
    }
}

/// A decrypted message's literal data and whether it was one-pass signed, after its signature verifies with `signer`;
/// or why it was refused, and in which call: decrypting (rPGP authenticates the first chunk here already), reading
/// the data, or verifying the signature.
fn read_message(path: &Path, reader: &SignedSecretKey, signer: &SignedPublicKey) -> Res<(Vec<u8>, bool)> {
    let msg = message(path)?;
    let mut msg = msg.decrypt(&Password::empty(), reader).map_err(|e| format!("decrypting: {e}"))?;
    let one_pass = msg.is_one_pass_signed();
    let data = msg.as_data_vec().map_err(|e| format!("reading: {e}"))?;
    msg.verify(signer).map_err(|e| format!("verifying the signature: {e}"))?;
    Ok((data, one_pass))
}

/// The message decrypted with a session key given outright, not unwrapped from its PKESK.
fn read_with_session_key(path: &Path, session_key: &[u8]) -> Res<Vec<u8>> {
    let key = PlainSessionKey::V6 { key: RawSessionKey::from(session_key.to_vec()) };
    let mut msg = message(path)?.decrypt_with_session_key(key).map_err(err)?;
    msg.as_data_vec().map_err(err)
}

fn verifies(sig: &Res<DetachedSignature>, key: &SignedPublicKey, data: &[u8]) -> bool {
    matches!(sig, Ok(s) if s.verify(key, data).is_ok())
}

/// A certificate the page made: version 6 keys of algorithms 30 and 35, the page's fingerprints, both self-signatures.
fn check_certificate(c: &mut Checks, dir: &Path, name: &str, expect: &serde_json::Value) -> Option<SignedPublicKey> {
    let cert = match certificate(&dir.join(format!("{name}.cert.asc"))) {
        Ok(cert) => cert,
        Err(e) => {
            c.check(false, format!("rPGP reads {name}'s certificate: {e}"));
            return None;
        }
    };
    let primary = &cert.primary_key;
    c.check(
        primary.version() == KeyVersion::V6 && primary.algorithm() == PublicKeyAlgorithm::MlDsa65Ed25519,
        format!("{name}'s primary key is version 6, algorithm 30 (ML-DSA-65+Ed25519)"),
    );
    c.check(
        Some(primary.fingerprint().to_string().as_str()) == expect[name]["primary"].as_str(),
        format!("{name}'s primary fingerprint is the page's"),
    );
    c.check(cert.public_subkeys.len() == 1, format!("{name}'s certificate holds one subkey"));
    if let Some(sub) = cert.public_subkeys.first() {
        c.check(
            sub.key.version() == KeyVersion::V6 && sub.key.algorithm() == PublicKeyAlgorithm::MlKem768X25519,
            format!("{name}'s subkey is version 6, algorithm 35 (ML-KEM-768+X25519)"),
        );
        if name != "carol" {
            c.check(
                Some(sub.key.fingerprint().to_string().as_str()) == expect[name]["subkey"].as_str(),
                format!("{name}'s subkey fingerprint is the page's"),
            );
        }
        c.check(sub.signatures.len() == 1, format!("{name}'s subkey has one binding signature"));
    }
    c.check(cert.details.direct_signatures.len() == 1, format!("{name}'s primary key has one direct key signature"));
    let bindings = cert.verify_bindings();
    c.check(
        bindings.is_ok(),
        format!(
            "rPGP verifies {name}'s direct key and subkey binding signatures{}",
            bindings.err().map(|e| format!(": {e}")).unwrap_or_default()
        ),
    );
    Some(cert)
}

fn check_secret_key(c: &mut Checks, dir: &Path, name: &str, cert: Option<&SignedPublicKey>) -> Option<SignedSecretKey> {
    let key = match secret_key(&dir.join(format!("{name}.key.asc"))) {
        Ok(key) => key,
        Err(e) => {
            c.check(false, format!("rPGP reads {name}'s secret key: {e}"));
            return None;
        }
    };
    let same = cert.is_some_and(|cert| {
        key.primary_key.fingerprint() == cert.primary_key.fingerprint()
            && key.secret_subkeys.len() == 1
            && cert.public_subkeys.len() == 1
            && key.secret_subkeys[0].key.fingerprint() == cert.public_subkeys[0].key.fingerprint()
    });
    c.check(same, format!("{name}'s secret key holds the keys of {name}'s certificate"));
    let unencrypted = !key.primary_key.secret_params().is_encrypted()
        && key.secret_subkeys.iter().all(|s| !s.key.secret_params().is_encrypted());
    c.check(unencrypted, format!("{name}'s secret keys are unencrypted (no passphrase)"));
    let bindings = key.verify_bindings();
    c.check(
        bindings.is_ok(),
        format!(
            "rPGP verifies the signatures of {name}'s secret key{}",
            bindings.err().map(|e| format!(": {e}")).unwrap_or_default()
        ),
    );
    Some(key)
}

/// rPGP's own key, message to the page's Bob and detached signature, for the page to read.
fn make_own(c: &mut Checks, out: &Path, bob_cert: &SignedPublicKey, bob_key: &SignedSecretKey) -> Res<()> {
    let mut rng = rand::thread_rng();
    let params = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::MlDsa65Ed25519)
        .can_certify(true)
        .can_sign(true)
        .feature_seipd_v2(true)
        .preferred_symmetric_algorithms([SymmetricKeyAlgorithm::AES256].into_iter().collect())
        .preferred_hash_algorithms([HashAlgorithm::Sha3_256, HashAlgorithm::Sha256].into_iter().collect())
        .preferred_aead_algorithms([(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb)].into_iter().collect())
        .subkey(
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(KeyType::MlKem768X25519)
                .can_encrypt(EncryptionCaps::All)
                .build()
                .map_err(err)?,
        )
        .build()
        .map_err(err)?;
    let key = params.generate(&mut rng).map_err(err)?;
    c.check(key.verify_bindings().is_ok(), "rPGP's own key's signatures verify in rPGP");
    let public = key.to_public_key();
    fs::create_dir_all(out).map_err(err)?;
    fs::write(out.join("rpgp.cert.asc"), public.to_armored_string(ArmorOptions::default()).map_err(err)?).map_err(err)?;

    let text = "Signed and encrypted by rPGP 0.22.0\n";
    fs::write(out.join("rpgp.text.txt"), text).map_err(err)?;
    let bob_sub = bob_cert.public_subkeys.first().ok_or("Bob's certificate has no subkey")?;
    let mut builder = MessageBuilder::from_bytes("", text.as_bytes().to_vec()).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::C4KiB,
    );
    builder
        .sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha3_256)
        .encrypt_to_key(&mut rng, bob_sub)
        .map_err(err)?;
    let armored = builder.to_armored_string(&mut rng, ArmorOptions::default()).map_err(err)?;
    let message_file = out.join("rpgp.message.asc");
    fs::write(&message_file, &armored).map_err(err)?;
    let back = read_message(&message_file, bob_key, &public);
    c.check(
        matches!(&back, Ok((data, true)) if data == text.as_bytes()),
        format!(
            "rPGP reads its own message back with the page's Bob, one-pass signed, its signature verifying{}",
            back.err().map(|e| format!(": {e}")).unwrap_or_default()
        ),
    );

    let sig = DetachedSignature::sign_text_data(
        &mut rng,
        &key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha3_256,
        text.as_bytes(),
    )
    .map_err(err)?;
    c.check(sig.verify(&public, text.as_bytes()).is_ok(), "rPGP's own detached text signature verifies in rPGP");
    fs::write(out.join("rpgp.detached.asc"), sig.to_armored_string(ArmorOptions::default()).map_err(err)?)
        .map_err(err)?;
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: rpgp-agrees <PGP_EXPORT_DIR>/pgp <out-dir>");
        return ExitCode::from(2);
    }
    let dir = PathBuf::from(&args[1]);
    let out = PathBuf::from(&args[2]);
    let mut c = Checks { run: 0, failed: 0 };
    let expect: serde_json::Value = match fs::read_to_string(dir.join("expect.json")).map_err(err)
        .and_then(|s| serde_json::from_str(&s).map_err(err))
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("expect.json: {e}");
            return ExitCode::from(2);
        }
    };
    let text = match fs::read(dir.join("text.txt")) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("text.txt: {e}");
            return ExitCode::from(2);
        }
    };
    let page_session_key = expect["session_key"].as_str().and_then(|s| hex::decode(s).ok()).unwrap_or_default();

    let alice = check_certificate(&mut c, &dir, "alice", &expect);
    let bob = check_certificate(&mut c, &dir, "bob", &expect);
    let carol = check_certificate(&mut c, &dir, "carol", &expect);
    let alice_key = check_secret_key(&mut c, &dir, "alice", alice.as_ref());
    let bob_key = check_secret_key(&mut c, &dir, "bob", bob.as_ref());
    let (Some(alice), Some(bob), Some(carol), Some(alice_key), Some(bob_key)) = (alice, bob, carol, alice_key, bob_key)
    else {
        println!("{} checks, {} failed", c.run, c.failed.max(1));
        return ExitCode::from(1);
    };

    // The message.
    let message_file = dir.join("message.asc");
    match message(&message_file) {
        Ok(Message::Encrypted { esk, .. }) => {
            let pkesks: Vec<_> = esk
                .iter()
                .filter_map(|e| match e {
                    Esk::PublicKeyEncryptedSessionKey(k) => Some(k),
                    _ => None,
                })
                .collect();
            c.check(
                esk.len() == 1
                    && pkesks.len() == 1
                    && pkesks[0].version() == PkeskVersion::V6
                    && pkesks[0].algorithm().ok() == Some(PublicKeyAlgorithm::MlKem768X25519),
                "the message has one version 6 PKESK of algorithm 35",
            );
            let named = pkesks.first().and_then(|k| k.fingerprint().ok().flatten()).map(|f| f.to_string());
            c.check(
                named.is_some() && named == bob.public_subkeys.first().map(|s| s.key.fingerprint().to_string()),
                "the PKESK names Bob's subkey by its fingerprint",
            );
        }
        Ok(_) => c.check(false, "the message is encrypted"),
        Err(e) => c.check(false, format!("rPGP reads the message: {e}")),
    }
    let unwrapped = unwrap_session_key(&message_file, &bob_key);
    c.check(
        matches!(&unwrapped, Ok(k) if *k == page_session_key),
        format!(
            "the session key Bob's subkey unwraps is the one the page used{}",
            match &unwrapped {
                Ok(k) if *k != page_session_key => " (it unwrapped another key)".into(),
                Err(e) => format!(": {e}"),
                _ => String::new(),
            }
        ),
    );
    let by_session_key = read_with_session_key(&message_file, &page_session_key);
    c.check(
        matches!(&by_session_key, Ok(data) if *data == text),
        format!(
            "the page's session key, given outright, decrypts the message (AES-256, OCB) to the text{}",
            by_session_key.err().map(|e| format!(": {e}")).unwrap_or_default()
        ),
    );
    let read = read_message(&message_file, &bob_key, &alice);
    c.check(
        matches!(&read, Ok((data, true)) if *data == text),
        format!(
            "Bob decrypts the message to the text, one-pass signed, Alice's signature verifying{}",
            read.err().map(|e| format!(": {e}")).unwrap_or_default()
        ),
    );
    c.check(
        matches!(read_message(&message_file, &bob_key, &carol), Err(e) if e.starts_with("verifying the signature")),
        "the message's signature does not verify with Carol's key",
    );
    // The PKESK names Bob's subkey, so Alice's key ring holds no key for it.
    c.check(
        matches!(read_message(&message_file, &alice_key, &alice), Err(e) if e.starts_with("decrypting") && e.contains("missing key")),
        "Alice's key cannot decrypt it: rPGP finds no key of hers for the PKESK",
    );

    // The detached signature.
    let sig = detached(&dir.join("detached.asc"));
    c.check(verifies(&sig, &alice, &text), "Alice's detached signature verifies over the text");
    c.check(!verifies(&sig, &carol, &text), "it does not verify with Carol's key");
    let mut other = text.clone();
    other.push(b'!');
    c.check(!verifies(&sig, &alice, &other), "it does not verify over another text");

    // Each broken file.
    let broken: Vec<String> = expect["broken"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let (mut messages, mut signatures) = (0, 0);
    for name in &broken {
        let file = dir.join(name);
        if name.starts_with("broken-message-") {
            // Where the page's own read stops: a changed key share or wrapped key leaves Bob no session key (AES key
            // wrap's integrity check, RFC 3394); a changed octet of the encrypted data unwraps the session key, and
            // then fails OCB's tag (RFC 7253).
            let at_the_data = name == "broken-message-seipd.asc";
            let unwrapped = unwrap_session_key(&file, &bob_key);
            let read = read_message(&file, &bob_key, &alice);
            let ok = read.is_err() && unwrapped.is_ok() == at_the_data;
            let why = match (&unwrapped, &read) {
                (Err(e), _) if !at_the_data => format!("Bob's subkey unwraps no session key ({e})"),
                (Ok(_), Err(e)) if at_the_data => format!("the session key unwraps, the data does not authenticate ({e})"),
                (_, Ok(_)) => "it was read".into(),
                (u, r) => format!("unwrapping: {:?}; reading: {:?}", u.as_ref().err(), r.as_ref().err()),
            };
            c.check(ok, format!("{name} is refused: {why}"));
            messages += 1;
        } else {
            c.check(!verifies(&detached(&file), &alice, &text), format!("{name} does not verify"));
            signatures += 1;
        }
    }
    c.check(messages == 4 && signatures == 3, "four broken messages and three broken detached signatures were read");

    // rPGP's own, for the page to read.
    if let Err(e) = make_own(&mut c, &out, &bob, &bob_key) {
        c.check(false, format!("rPGP makes its own key, message and detached signature: {e}"));
    } else {
        c.check(true, format!("rPGP wrote its certificate, a message to Bob and a detached signature to {}", out.display()));
    }

    println!("{} checks, {} failed", c.run, c.failed);
    if c.failed == 0 {
        println!(
            "rPGP 0.22.0 agrees with the OpenPGP lab: three certificates and two secret keys read, the message decrypted \
             with the page's session key and Alice's signature verifying, the detached signature, and seven broken files \
             refused; it made a key, a message to Bob and a detached signature for the lab to read"
        );
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
