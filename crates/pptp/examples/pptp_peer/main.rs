//! A PPTP server for smoke tests on one disposable host, run as root (raw
//! GRE). It serves one call at a time on TCP 1723, assigns fixed addresses,
//! and answers ICMP echo requests sent through the tunnel to its own address
//! itself, so a ping makes a real round trip without touching the host's
//! routing. Never part of a product: the server role needs `test-peer`.
//!
//! pptp_peer LISTEN USERNAME PASSWORD LOCAL ASSIGNED DNS
#[cfg(unix)]
mod server;

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    server::main()
}

#[cfg(not(unix))]
fn main() {
    eprintln!("pptp_peer runs on Linux and macOS.");
}
