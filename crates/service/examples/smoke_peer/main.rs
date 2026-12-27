//! The WireGuard server of the Android smoke test (`scripts/android/smoke.py`).
//! Needs no privileges and changes nothing on the computer. Not shipped.
//!
//!     smoke_peer <directory> <udp-port> <endpoint>
//!
//! `endpoint` is where the phone reaches the port. The first start generates
//! both key pairs, keeps them in `directory` and writes the client's profile
//! there; another start on the same directory is the same server again, for a
//! server that comes back. Prints "ready", then for each line on its input one
//! line of JSON with what has arrived. Ends with its input, so it cannot
//! outlive who started it. It never prints a key.
mod peer;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use gotatun::x25519::{PublicKey, StaticSecret};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{self, BufRead, Read, Write},
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const KEYS: &str = "keys";
const PROFILE: &str = "client.conf";

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [directory, port, endpoint] = arguments.as_slice() else {
        return Err("smoke_peer <directory> <udp-port> <endpoint>".into());
    };
    let (port, endpoint) = (port.parse()?, endpoint.parse()?);
    let (server, client) = keys(Path::new(directory), endpoint)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let peer = runtime.block_on(peer::Peer::start(server, client, port))?;
    println!("ready");
    for line in io::stdin().lock().lines() {
        line?;
        println!("{}", serde_json::to_string(&peer.arrived())?);
    }
    Ok(())
}

/// The server's private and the client's public key, from an earlier start or
/// new ones.
fn keys(directory: &Path, endpoint: SocketAddr) -> io::Result<([u8; 32], [u8; 32])> {
    let path = directory.join(KEYS);
    let mut stored = [0; 64];
    match fs::read(&path) {
        Ok(found) if found.len() == stored.len() => stored.copy_from_slice(&found),
        Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let (server, client) = (random_key()?, random_key()?);
            let public = |private| PublicKey::from(&StaticSecret::from(private));
            let profile = peer::profile(
                &STANDARD.encode(client),
                &STANDARD.encode(public(server).as_bytes()),
                endpoint,
            );
            stored[..32].copy_from_slice(&server);
            stored[32..].copy_from_slice(public(client).as_bytes());
            write_private(&directory.join(PROFILE), profile.as_bytes())?;
            write_private(&path, &stored)?;
        }
        Err(error) => return Err(error),
    }
    let (server, client) = stored.split_at(32);
    Ok((server.try_into().unwrap(), client.try_into().unwrap()))
}

fn random_key() -> io::Result<[u8; 32]> {
    let mut key = [0; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    Ok(key)
}

fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(content)
}
