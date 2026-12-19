//! graviola 0.4.6's ML-KEM-768 (FIPS 203) answering one request a line, for src/lib/tls/graviolaMlKem.test.ts
//! (checklist row 4.4g.51). Its deterministic entry points, keygen_internal from d || z, encaps_internal from m and
//! decaps_internal, and DecapKey::as_bytes, are public in graviola but hidden from its documentation, where it says they
//! are for its own testing; generate, encaps, decaps and EncapKey::from_bytes are its documented API.
//!
//!     kg SEED64            -> ok EK DK          the keys from d || z (keygen_internal), dk as FIPS 203 encodes it
//!     kgr                  -> ok ID EK DK       a random key (generate), kept under ID for decr
//!     enc EK M             -> ok CT SS          encapsulation from m (from_bytes, then encaps_internal)
//!     encr EK              -> ok CT SS          encapsulation with graviola's own randomness (from_bytes, then encaps)
//!     dec SEED64 CT        -> ok SS             decapsulation by the key keygen_internal makes from SEED64
//!     decr ID CT           -> ok SS             decapsulation by the random key ID (decaps_internal, which keeps it)
//!
//! Every value is hex. A refused encapsulation key answers "error" and graviola's error, as `{:?}` prints it.
use graviola::key_agreement::mlkem768::{Ciphertext, DecapKey, EncapKey, Message};
use std::io::{BufRead, Write};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != 2 * N {
        return Err(format!("expected {N} bytes, got {} hex digits", s.len()));
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn answer(words: &[&str], keys: &mut Vec<DecapKey>) -> Result<String, String> {
    match words {
        ["kg", seed] => {
            let dk = DecapKey::keygen_internal(&unhex::<64>(seed)?);
            Ok(format!("ok {} {}", hex(&dk.encapsulation_key().as_bytes()), hex(&dk.as_bytes())))
        }
        ["kgr"] => {
            let dk = DecapKey::generate().map_err(|e| format!("{e:?}"))?;
            let line = format!("ok {} {} {}", keys.len(), hex(&dk.encapsulation_key().as_bytes()), hex(&dk.as_bytes()));
            keys.push(dk);
            Ok(line)
        }
        ["enc", ek, m] => match EncapKey::from_bytes(&unhex::<1184>(ek)?) {
            Ok(ek) => {
                let (ss, ct) = ek.encaps_internal(Message(unhex::<32>(m)?));
                Ok(format!("ok {} {}", hex(ct.as_ref()), hex(ss.as_ref())))
            }
            Err(e) => Ok(format!("error {e:?}")),
        },
        ["encr", ek] => match EncapKey::from_bytes(&unhex::<1184>(ek)?) {
            Ok(ek) => {
                let (ss, ct) = ek.encaps().map_err(|e| format!("{e:?}"))?;
                Ok(format!("ok {} {}", hex(ct.as_ref()), hex(ss.as_ref())))
            }
            Err(e) => Ok(format!("error {e:?}")),
        },
        ["dec", seed, ct] => {
            let dk = DecapKey::keygen_internal(&unhex::<64>(seed)?);
            let ss = dk.decaps_internal(&Ciphertext::from(unhex::<1088>(ct)?));
            Ok(format!("ok {}", hex(ss.as_ref())))
        }
        ["decr", id, ct] => {
            let i: usize = id.parse().map_err(|_| format!("not a key id: {id}"))?;
            let dk = keys.get(i).ok_or(format!("no key {i}"))?;
            let ss = dk.decaps_internal(&Ciphertext::from(unhex::<1088>(ct)?));
            Ok(format!("ok {}", hex(ss.as_ref())))
        }
        _ => Err(format!("unknown request {:?}", words.first())),
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    let mut keys = Vec::new();
    for line in stdin.lock().lines() {
        let line = line.expect("a line");
        let words: Vec<&str> = line.split_whitespace().collect();
        let reply = answer(&words, &mut keys).unwrap_or_else(|e| format!("fail {}", e.replace(' ', "_")));
        writeln!(out, "{reply}").expect("stdout");
        out.flush().expect("stdout");
    }
}
