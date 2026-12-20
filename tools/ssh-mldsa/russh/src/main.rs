//! russh 0.66.2 as the fourth SSH implementation of the CI job ssh-mldsa (checklist row 4.4m.1), its host keys and
//! signatures RustCrypto's ssh-key 0.7.0: the composites ssh-mldsa44-ed25519 and ssh-mldsa87-p384 of
//! draft-ietf-sshm-composite-sigs-01, on RustCrypto's ml-dsa, ed25519-dalek and p384, none of them the maths of
//! OpenSSH (libcrux), x/crypto (Go's crypto/mldsa) or wolfSSH (wolfCrypt). One binary, six commands:
//!
//!   list
//!       The host key algorithms russh offers by default (`Preferred::DEFAULT.key`), one a line.
//!   keygen ALGORITHM PRIVATE_OUT PUBLIC_OUT
//!       A host key of ALGORITHM (`PrivateKey::random`), written as an OpenSSH private key (`to_openssh`) and as one
//!       authorized_keys line.
//!   pubof PRIVATE_KEY
//!       The authorized_keys line of an OpenSSH private key, as ssh-key reads it.
//!   server PORT USER_PUBLIC HOST_KEY...
//!       Listens on 127.0.0.1:PORT until killed: mlkem768x25519-sha256 alone (RFC 10042), the host key algorithms of
//!       the host keys given, the one user key in USER_PUBLIC; an exec request is answered with
//!       "russh 0.66.2 ran: COMMAND" and exit status 0. russh signs the exchange hash inside its key exchange, so this
//!       server records nothing: its signatures reach the page through the clients that read them. Its host key
//!       preference is russh's own default list (`Preferred::DEFAULT.key`: ssh-ed25519 and the two composites); its
//!       KEXINIT names only the algorithms of the keys it holds, as russh filters that list by them.
//!   server-host-keys-only PORT USER_PUBLIC HOST_KEY...
//!       The same, its host key preference the algorithms of the keys given and nothing else. russh sends that list as
//!       its server-sig-algs too (src/server/session.rs), so the list names no ssh-ed25519, though the server still
//!       accepts the Ed25519 user key: RFC 8308 section 3.1 says a server MUST enumerate in server-sig-algs every
//!       public key algorithm it might accept in user authentication. This mode is there to show that difference.
//!   client PORT ALGORITHMS PINNED_PUBLIC USER USER_PRIVATE COMMAND CAPTURE_DIR LABEL
//!       Connects to 127.0.0.1:PORT offering ALGORITHMS as its host key algorithms and mlkem768x25519-sha256 alone,
//!       accepts the host key only if its blob is PINNED_PUBLIC's, runs COMMAND and prints "read: LINE". The server's
//!       host key and signature, and the exchange hash H they were verified over, which russh keeps as the session
//!       identifier (RFC 4253 section 7.2) and gives back from `Handle::agent_session_binding`, are written to
//!       CAPTURE_DIR under LABEL.
//!   verify DIR
//!       Reads the cases DIR/cases.json, each an algorithm, a public key blob, data and a signature blob, and says for
//!       each whether ssh-key verifies the signature (`PublicKey::from_bytes`, `Signature::try_from`, then
//!       `Verifier::verify`).
//!
//! Every outcome is one line on stdout, which tools/ssh-mldsa/matrix.py reads.

use std::borrow::Cow;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64;
use russh::client::{self, Handle};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{self, Auth, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelMsg, Disconnect, Preferred, kex};
use signature::Verifier;
use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey, Signature};
use tokio::net::TcpListener;

const NAME: &str = "russh 0.66.2";
const KEX: kex::Name = kex::MLKEM768X25519_SHA256;

type Res<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn read(path: &str) -> Res<Vec<u8>> {
    fs::read(path).map_err(|e| format!("{path}: {e}"))
}

/// An authorized_keys line: the algorithm, the base64 blob and no comment.
fn authorized_line(key: &PublicKey) -> Res<String> {
    Ok(format!("{} {}\n", key.algorithm(), BASE64.encode(&key.to_bytes().map_err(err)?)))
}

/// The blob of an authorized_keys line, read without ssh-key, so that a key type it does not know can still be pinned
/// (and then never matched).
fn raw_blob(path: &str) -> Res<Vec<u8>> {
    let text = String::from_utf8(read(path)?).map_err(err)?;
    let field = text.split_whitespace().nth(1).ok_or(format!("{path}: not an authorized_keys line"))?;
    BASE64.decode(field.as_bytes()).map_err(|e| format!("{path}: {e}"))
}

fn private_key(path: &str) -> Res<PrivateKey> {
    PrivateKey::from_openssh(read(path)?).map_err(|e| format!("{path}: {e}"))
}

fn keygen(algorithm: &str, private_out: &str, public_out: &str) -> Res<()> {
    let algo = Algorithm::from_str(algorithm).map_err(err)?;
    if !matches!(algo, Algorithm::MlDsa44Ed25519 | Algorithm::MlDsa87P384) {
        return Err(format!("keygen: not one of russh's ML-DSA host key algorithms: {algorithm}"));
    }
    let key = PrivateKey::random(&mut rand::rng(), algo).map_err(err)?;
    let pem = key.to_openssh(LineEnding::LF).map_err(err)?;
    // 0600, as ssh-keygen refuses to read a private key file others can read.
    let mut f = OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(private_out).map_err(err)?;
    f.write_all(pem.as_bytes()).map_err(err)?;
    fs::write(public_out, authorized_line(key.public_key())?).map_err(err)?;
    Ok(())
}

fn first_string(blob: &[u8]) -> Option<String> {
    let n = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    String::from_utf8(blob.get(4..4 + n)?.to_vec()).ok()
}

// --- server ---------------------------------------------------------------------------------------------------------

#[derive(Clone)]
struct PeerServer {
    user: Arc<Vec<u8>>,
}

impl server::Server for PeerServer {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
    fn handle_session_error(&mut self, error: russh::Error) {
        println!("the handshake failed: {error}");
    }
}

impl server::Handler for PeerServer {
    type Error = russh::Error;

    async fn auth_publickey(&mut self, _: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        let offered = key.public_key.to_bytes().map_err(russh::Error::from)?;
        Ok(if offered == *self.user { Auth::Accept } else { Auth::reject() })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        session.channel_success(channel)?;
        session.data(channel, format!("{NAME} ran: {command}\n").into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        println!("session done: kex {}, ran {command}", KEX.as_ref());
        Ok(())
    }
}

async fn serve(port: &str, user_public: &str, host_keys: &[String], host_keys_only: bool) -> Res<()> {
    let user = PublicKey::from_openssh(String::from_utf8(read(user_public)?).map_err(err)?.trim()).map_err(err)?;
    let keys = host_keys.iter().map(|k| private_key(k)).collect::<Res<Vec<_>>>()?;
    let config = server::Config {
        keys: keys.clone(),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        inactivity_timeout: Some(Duration::from_secs(60)),
        preferred: Preferred {
            kex: Cow::Owned(vec![KEX, kex::EXTENSION_SUPPORT_AS_SERVER, kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER]),
            key: if host_keys_only {
                Cow::Owned(keys.iter().map(|k| k.algorithm()).collect())
            } else {
                Preferred::DEFAULT.key
            },
            ..Preferred::DEFAULT
        },
        ..Default::default()
    };
    let listener = TcpListener::bind(format!("127.0.0.1:{port}")).await.map_err(err)?;
    println!("{NAME}, listening");
    let mut peer = PeerServer { user: Arc::new(user.to_bytes().map_err(err)?) };
    peer.run_on_socket(Arc::new(config), &listener).await.map_err(err)
}

// --- client ---------------------------------------------------------------------------------------------------------

struct PeerClient {
    pinned: Vec<u8>,
}

impl client::Handler for PeerClient {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let blob = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.to_bytes().map_err(russh::Error::from)?,
            PublicKeyOrCertificate::Certificate(_) => Vec::new(),
        };
        if blob == self.pinned {
            return Ok(true);
        }
        println!("the host key is not the pinned one");
        Ok(false)
    }
}

#[allow(clippy::too_many_arguments)]
async fn client(
    port: &str,
    algorithms: &str,
    pinned_public: &str,
    user: &str,
    user_private: &str,
    command: &str,
    capture_dir: &str,
    label: &str,
) -> Res<bool> {
    let offered = algorithms.split(',').map(Algorithm::from_str).collect::<Result<Vec<_>, _>>().map_err(err)?;
    let config = client::Config {
        inactivity_timeout: Some(Duration::from_secs(20)),
        preferred: Preferred {
            kex: Cow::Owned(vec![KEX, kex::EXTENSION_SUPPORT_AS_CLIENT, kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT]),
            key: Cow::Owned(offered),
            ..Preferred::DEFAULT
        },
        ..Default::default()
    };
    let handler = PeerClient { pinned: raw_blob(pinned_public)? };
    let mut handle: Handle<PeerClient> = match client::connect(Arc::new(config), ("127.0.0.1", port.parse::<u16>().map_err(err)?), handler).await {
        Ok(h) => h,
        Err(e) => {
            println!("the handshake failed: {e}");
            return Ok(false);
        }
    };
    let binding = handle.agent_session_binding().ok_or("no session binding after the first key exchange")?.clone();
    let algorithm = first_string(binding.signature()).ok_or("the server's signature names no algorithm")?;
    println!("host key algorithm: {algorithm}");
    if capture_dir != "-" {
        let line = serde_json::json!({
            "label": label,
            "seen_by": "the russh client, as it verified it",
            "algorithm": algorithm,
            "host_key": BASE64.encode(binding.host_key()),
            "h": BASE64.encode(binding.session_id().as_ref()),
            "signature": BASE64.encode(binding.signature()),
        });
        let mut f = OpenOptions::new().create(true).append(true).open(Path::new(capture_dir).join("captures.jsonl")).map_err(err)?;
        writeln!(f, "{line}").map_err(err)?;
    }
    let key = Arc::new(private_key(user_private)?);
    let auth = handle.authenticate_publickey(user, PrivateKeyWithHashAlg::new(key, None)).await.map_err(err)?;
    if !auth.success() {
        println!("the user key was refused");
        return Ok(false);
    }
    let mut channel = handle.channel_open_session().await.map_err(err)?;
    channel.exec(true, command).await.map_err(err)?;
    let (mut out, mut status) = (Vec::new(), None);
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { ref data } => out.extend_from_slice(data),
            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            _ => {}
        }
    }
    for line in String::from_utf8_lossy(&out).lines() {
        println!("read: {line}");
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    if status != Some(0) {
        println!("the command failed: exit status {status:?}");
        return Ok(false);
    }
    println!("kex: {}", KEX.as_ref());
    Ok(true)
}

// --- verify ---------------------------------------------------------------------------------------------------------

fn verify(dir: &str) -> Res<()> {
    let cases: Vec<serde_json::Value> =
        serde_json::from_slice(&read(&format!("{dir}/cases.json"))?).map_err(err)?;
    let field = |c: &serde_json::Value, k: &str| -> Res<Vec<u8>> {
        BASE64.decode(c[k].as_str().ok_or(format!("a case without {k}"))?.as_bytes()).map_err(err)
    };
    for c in &cases {
        let name = c["name"].as_str().unwrap_or("?");
        let key = match PublicKey::from_bytes(&field(c, "public_key")?) {
            Ok(k) => k,
            Err(e) => {
                println!("{name}: refused, the key: {e}");
                continue;
            }
        };
        let sig = match Signature::try_from(field(c, "signature")?.as_slice()) {
            Ok(s) => s,
            Err(e) => {
                println!("{name}: refused, the signature: {e}");
                continue;
            }
        };
        match Verifier::verify(&key, &field(c, "data")?, &sig) {
            Ok(()) => println!("{name}: verified, {}", key.algorithm()),
            Err(e) => println!("{name}: refused, {e}"),
        }
    }
    Ok(())
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: russh-peer list | keygen ALGORITHM PRIVATE_OUT PUBLIC_OUT | pubof PRIVATE_KEY | \
         server[-host-keys-only] PORT USER_PUBLIC HOST_KEY... | client PORT ALGORITHMS PINNED_PUBLIC USER USER_PRIVATE COMMAND CAPTURE_DIR LABEL | \
         verify DIR"
    );
    ExitCode::from(2)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let done = match a.as_slice() {
        ["list"] => {
            for algo in Preferred::DEFAULT.key.iter() {
                println!("{algo}");
            }
            Ok(true)
        }
        ["keygen", algo, private_out, public_out] => keygen(algo, private_out, public_out).map(|_| true),
        ["pubof", path] => private_key(path).and_then(|k| authorized_line(k.public_key())).map(|l| {
            print!("{l}");
            true
        }),
        [mode @ ("server" | "server-host-keys-only"), port, user_public, keys @ ..] if !keys.is_empty() => {
            let keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
            serve(port, user_public, &keys, *mode == "server-host-keys-only").await.map(|_| true)
        }
        ["client", port, algos, pinned, user, user_private, command, dir, label] => {
            client(port, algos, pinned, user, user_private, command, dir, label).await
        }
        ["verify", dir] => verify(dir).map(|_| true),
        _ => return usage(),
    };
    match done {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
