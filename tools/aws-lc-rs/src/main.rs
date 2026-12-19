//! aws-lc-rs 1.20.0's ML-DSA (FIPS 204) answering one request a line, for src/lib/pki/awsLcRsMlDsa.test.ts (checklist row
//! 4.4f.33). SET is 44, 65 or 87; every value is hex, "-" an empty context or message.
//!
//!     kg SET SEED                -> ok PK SK SEED P8    PqdsaKeyPair::from_seed: the public key, the expanded private
//!                                                       key (as_raw_bytes), the seed it gives back (seed, new in 1.20.0)
//!                                                       and its PKCS #8 (to_pkcs8v1, the seed form)
//!     gen SET                    -> ok SEED PK          a key from generate, and the seed it gives back
//!     p8 SET DER                 -> ok PK               PqdsaKeyPair::from_pkcs8 (any of RFC 9881's three forms)
//!     raw SET SK                 -> ok PK               PqdsaKeyPair::from_raw_private_key (the expanded form)
//!     sign SET SEED CTX MSG      -> ok SIG              sign_with_context (new in 1.20.0) by the key from SEED
//!     vfy SET PK SIG CTX MSG     -> ok                  PqdsaVerifier::verify_with_context (new in 1.20.0)
//!
//! A refusal answers "error" and what aws-lc-rs gives, as `{:?}` prints it, without spaces.
use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{
    KeyPair, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerifier, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65,
    ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};
use std::io::{BufRead, Write};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s == "-" {
        return Ok(Vec::new());
    }
    if s.len() % 2 != 0 {
        return Err("odd hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

fn signing(set: &str) -> Result<&'static PqdsaSigningAlgorithm, String> {
    match set {
        "44" => Ok(&ML_DSA_44_SIGNING),
        "65" => Ok(&ML_DSA_65_SIGNING),
        "87" => Ok(&ML_DSA_87_SIGNING),
        _ => Err(format!("no ML-DSA set {set}")),
    }
}

fn refused<E: std::fmt::Debug>(e: E) -> String {
    format!("error {}", format!("{e:?}").replace(' ', ""))
}

fn answer(words: &[&str]) -> Result<String, String> {
    match words {
        ["kg", set, seed] => match PqdsaKeyPair::from_seed(signing(set)?, &unhex(seed)?) {
            Ok(k) => {
                let sk = k.private_key().as_raw_bytes().map_err(|e| format!("{e:?}"))?;
                let back = k.seed().map_err(|e| format!("{e:?}"))?;
                let p8 = k.to_pkcs8v1().map_err(|e| format!("{e:?}"))?;
                Ok(format!("ok {} {} {} {}", hex(k.public_key().as_ref()), hex(sk.as_ref()), hex(back.as_ref()), hex(p8.as_ref())))
            }
            Err(e) => Ok(refused(e)),
        },
        ["gen", set] => {
            let k = PqdsaKeyPair::generate(signing(set)?).map_err(|e| format!("{e:?}"))?;
            let seed = k.seed().map_err(|e| format!("{e:?}"))?;
            Ok(format!("ok {} {}", hex(seed.as_ref()), hex(k.public_key().as_ref())))
        }
        ["p8", set, der] => match PqdsaKeyPair::from_pkcs8(signing(set)?, &unhex(der)?) {
            Ok(k) => Ok(format!("ok {}", hex(k.public_key().as_ref()))),
            Err(e) => Ok(refused(e)),
        },
        ["raw", set, sk] => match PqdsaKeyPair::from_raw_private_key(signing(set)?, &unhex(sk)?) {
            Ok(k) => Ok(format!("ok {}", hex(k.public_key().as_ref()))),
            Err(e) => Ok(refused(e)),
        },
        ["sign", set, seed, ctx, msg] => {
            let k = PqdsaKeyPair::from_seed(signing(set)?, &unhex(seed)?).map_err(|e| format!("{e:?}"))?;
            let mut sig = vec![0u8; k.algorithm().signature_len()];
            match k.sign_with_context(&unhex(msg)?, &unhex(ctx)?, &mut sig) {
                Ok(n) => Ok(format!("ok {}", hex(&sig[..n]))),
                Err(e) => Ok(refused(e)),
            }
        }
        ["vfy", set, pk, sig, ctx, msg] => {
            let alg = match *set {
                "44" => &ML_DSA_44,
                "65" => &ML_DSA_65,
                "87" => &ML_DSA_87,
                _ => return Err(format!("no ML-DSA set {set}")),
            };
            let parsed = match ParsedPublicKey::new(alg, unhex(pk)?) {
                Ok(p) => p,
                Err(e) => return Ok(refused(e)),
            };
            let verifier = PqdsaVerifier::new(&parsed).map_err(|e| format!("{e:?}"))?;
            match verifier.verify_with_context(&unhex(msg)?, &unhex(ctx)?, &unhex(sig)?) {
                Ok(()) => Ok("ok".into()),
                Err(e) => Ok(refused(e)),
            }
        }
        _ => Err(format!("unknown request {:?}", words.first())),
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("a line");
        let words: Vec<&str> = line.split_whitespace().collect();
        let reply = answer(&words).unwrap_or_else(|e| format!("fail {}", e.replace(' ', "_")));
        writeln!(out, "{reply}").expect("stdout");
        out.flush().expect("stdout");
    }
}
