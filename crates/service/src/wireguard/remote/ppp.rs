//! PPP links: pppd over pptp (PPTP), or over xl2tpd inside an IPsec
//! transport-mode SA (L2TP). The hook reports the link once pppd has it up.
use super::{
    Configuration, EngineError, FailureCode, Report, Session,
    helpers::{self, Helper, IP_DOWN, IP_UP, Launch},
    strongswan::Charon,
};
use crate::wireguard::{
    backend::{trusted_program, trusted_setuid_program},
    journal::ChildRecord,
    process::Role,
};
use mastervpn_core::remote_access::ipv4_server;
use std::{
    ffi::OsStr,
    io::Read,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

const LAC: &str = "mastervpn";
/// The name L2TP servers are told for this computer, in place of its own.
const LOCAL_NAME: &str = "localhost";

pub(super) const PPPD: &[&str] = &["/usr/sbin/pppd", "/sbin/pppd"];
pub(super) const XL2TPD: &[&str] = &["/usr/sbin/xl2tpd", "/sbin/xl2tpd"];
pub(super) const PPTP: &[&str] = &["/usr/sbin/pptp", "/sbin/pptp"];

pub(super) fn pppd() -> Result<PathBuf, EngineError> {
    trusted_setuid_program(PPPD)
}
pub(super) fn xl2tpd() -> Result<PathBuf, EngineError> {
    trusted_program(XL2TPD)
}
pub(super) fn pptp() -> Result<PathBuf, EngineError> {
    trusted_program(PPTP)
}

/// pppd's options: MS-CHAPv2 only, the session's link name, the hook as
/// ip-up and ip-down with the session directory, and no routes or DNS of
/// its own. Credentials were checked to hold no quote, backslash or control
/// character, so quoting them is enough. `name` also keeps pppd from telling
/// the server this computer's own.
pub(super) fn options(
    dir: &Path,
    link: &str,
    username: &str,
    password: &str,
    mtu: u16,
    pty: Option<&str>,
) -> Zeroizing<String> {
    let dir = dir.display();
    // PPTP: MPPE inside PPP is its only encryption, negotiated over CCP.
    let ccp = if pty.is_some() {
        "require-mppe-128"
    } else {
        "noccp"
    };
    let settings = format!(
        "ifname {link}
ipparam {dir}
ip-up-script {IP_UP}
ip-down-script {IP_DOWN}
logfile {dir}/ppp.log
noauth
nodefaultroute
noipdefault
noipv6
usepeerdns
ipcp-accept-local
ipcp-accept-remote
refuse-eap
refuse-pap
refuse-chap
refuse-mschap
nobsdcomp
nodeflate
novj
{ccp}
mtu {mtu}
mru {mtu}
lcp-echo-interval 10
lcp-echo-failure 3
maxfail 1
"
    );
    let dialer = pty.map_or_else(String::new, |pty| format!("pty \"{pty}\"\nnodetach\n"));
    let parts = [
        settings.as_str(),
        &dialer,
        "name \"",
        username,
        "\"\npassword \"",
        password,
        "\"\n",
    ];
    // Never grown, which would leave a copy of the password behind.
    let mut text = Zeroizing::new(String::with_capacity(
        parts.iter().map(|part| part.len()).sum(),
    ));
    parts.iter().for_each(|part| text.push_str(part));
    text
}

/// xl2tpd's configuration: one LAC, dialled through the control FIFO once
/// the IPsec SA is up; never in the kernel, so the SA's policy sees it.
/// Access control with no `[lns]` section refuses every incoming tunnel.
pub(super) fn xl2tpd_configuration(server: IpAddr, local: IpAddr, ppp_options: &Path) -> String {
    format!(
        "[global]
listen-addr = {local}
port = 1701
force userspace = yes
access control = yes

[lac {LAC}]
lns = {server}
hostname = {LOCAL_NAME}
pppoptfile = {}
length bit = yes
redial = no
autodial = no
",
        ppp_options.display()
    )
}

/// The address this computer reaches `server` from when the packet carries the
/// session's off-tunnel `mark`, as the kernel would choose it. xl2tpd's socket
/// must bind it: with the whole internet selected, an unmarked lookup picks the
/// tunnel's own address, which the mark rule re-routes but cannot re-address,
/// and the IPsec transport policy (physical address to server) then never
/// matches and the guard drops the packets.
pub(super) fn local_address(server: IpAddr, mark: u32) -> Result<IpAddr, EngineError> {
    let socket =
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|_| EngineError::NotRunning)?;
    let value = mark as libc::c_int;
    // SAFETY: the descriptor is live; the value is a c_int of the stated size.
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if set != 0 {
        return Err(EngineError::NotRunning);
    }
    socket
        .connect((server, 1701))
        .and_then(|()| socket.local_addr())
        .map(|address| address.ip())
        .ok()
        .filter(|address| !address.is_unspecified() && address.is_ipv4())
        .ok_or(EngineError::NotRunning)
}

/// The failure pppd's log describes, by how pppd's own lines begin (2.4.9 to
/// 2.5.2). The server's text comes only later in a line, with its control
/// characters escaped, so it cannot begin one. The refused sign-in was seen
/// with a live server; the others are UNVERIFIED.
pub(super) fn classify_log(log: &str) -> Option<FailureCode> {
    let begins = |beginnings: &[&str]| {
        log.lines()
            .any(|line| beginnings.iter().any(|text| line.starts_with(text)))
    };
    if begins(&[
        "MS-CHAP authentication failed",
        "MS-CHAPv2 mutual authentication failed",
        "CHAP authentication failed",
    ]) {
        Some(FailureCode::AuthenticationRejected)
    } else if begins(&["MPPE required"]) {
        Some(FailureCode::UnsupportedConfiguration)
    } else if begins(&[
        "LCP: timeout sending",
        "Connection terminated.",
        "Modem hangup",
    ]) {
        Some(FailureCode::PeerUnreachable)
    } else {
        None
    }
}

/// pppd's exit status as a failure. UNVERIFIED against live servers.
pub(super) fn classify_exit(code: Option<i32>) -> FailureCode {
    match code {
        Some(19 | 11) => FailureCode::AuthenticationRejected,
        Some(15 | 16 | 8) => FailureCode::PeerUnreachable,
        Some(10) => FailureCode::UnsupportedConfiguration,
        _ => FailureCode::Transport,
    }
}

/// The start of pppd's log. It quotes the server, in any bytes.
fn read_log(dir: &Path) -> String {
    let mut log = Vec::new();
    if let Ok(file) = std::fs::File::open(dir.join("ppp.log")) {
        let _ = file.take(64 * 1024).read_to_end(&mut log);
    }
    String::from_utf8_lossy(&log).into_owned()
}

/// Whether pppd's log in the session directory shows a refused login.
pub(super) fn login_rejected(dir: &Path) -> bool {
    classify_log(&read_log(dir)) == Some(FailureCode::AuthenticationRejected)
}

/// Makes `address` its own peer on `link`. pppd gives the link the address the
/// server chose for itself, and for it the kernel keeps a host route in the main
/// table, which would take that one host into the tunnel whatever the user
/// selected. An address without another peer has no such route
/// (`fib_add_ifaddr`), and setting the peer removes the one there was.
fn drop_peer(kernel: &impl LinkAddresses, link: &str, address: Ipv4Addr) -> std::io::Result<()> {
    kernel.set_peer(link, address)?;
    if kernel.address(link)? != address || kernel.peer(link)? != address {
        return Err(std::io::Error::other("the link has another address"));
    }
    Ok(())
}

/// A link's address and its peer's, behind a trait so that a test can stand in
/// for the kernel.
trait LinkAddresses {
    fn set_peer(&self, link: &str, peer: Ipv4Addr) -> std::io::Result<()>;
    fn address(&self, link: &str) -> std::io::Result<Ipv4Addr>;
    fn peer(&self, link: &str) -> std::io::Result<Ipv4Addr>;
}

/// The kernel, by requests on any socket.
struct Kernel(UdpSocket);

impl Kernel {
    fn new() -> std::io::Result<Self> {
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map(Self)
    }
}

impl LinkAddresses for Kernel {
    fn set_peer(&self, link: &str, peer: Ipv4Addr) -> std::io::Result<()> {
        let request = peer_request(link, peer)?;
        // SAFETY: the descriptor is live and the kernel reads one ifreq.
        let result =
            unsafe { libc::ioctl(self.0.as_raw_fd(), libc::SIOCSIFDSTADDR, &raw const request) };
        if result != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    fn address(&self, link: &str) -> std::io::Result<Ipv4Addr> {
        link_address(&self.0, link, libc::SIOCGIFADDR)
    }
    fn peer(&self, link: &str) -> std::io::Result<Ipv4Addr> {
        link_address(&self.0, link, libc::SIOCGIFDSTADDR)
    }
}

/// A request about `link`'s address, all zero but for the name.
fn link_request(link: &str) -> std::io::Result<libc::ifreq> {
    // SAFETY: an all-zero ifreq is a valid value of the plain C struct.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // The last byte stays zero.
    if link.is_empty() || link.len() >= request.ifr_name.len() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    for (to, from) in request.ifr_name.iter_mut().zip(link.bytes()) {
        *to = from as libc::c_char;
    }
    Ok(request)
}

/// What `SIOCSIFDSTADDR` takes to make `peer` the link's peer.
fn peer_request(link: &str, peer: Ipv4Addr) -> std::io::Result<libc::ifreq> {
    let mut request = link_request(link)?;
    let address = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(peer).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: a sockaddr_in is as large as the sockaddr it is written over.
    unsafe {
        (&raw mut request.ifr_ifru)
            .cast::<libc::sockaddr_in>()
            .write_unaligned(address);
    }
    Ok(request)
}

fn link_address(socket: &UdpSocket, link: &str, which: libc::Ioctl) -> std::io::Result<Ipv4Addr> {
    let mut request = link_request(link)?;
    // SAFETY: the descriptor is live; the kernel fills the one ifreq, whose
    // union then holds a sockaddr_in.
    let (result, address) = unsafe {
        let result = libc::ioctl(socket.as_raw_fd(), which, &raw mut request);
        let address = (&raw const request.ifr_ifru)
            .cast::<libc::sockaddr_in>()
            .read_unaligned();
        (result, address)
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if address.sin_family != libc::AF_INET as libc::sa_family_t {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)))
}

/// Watches the hook's reports for a PPP link.
struct Link {
    dir: Option<PathBuf>,
    /// Its interface name.
    name: String,
    up: bool,
}

impl Link {
    /// A refused login on a link that never came up.
    fn rejected(&self) -> bool {
        !self.up && self.dir.as_deref().is_some_and(login_rejected)
    }

    /// The report once up, with the server's own address off the link; a down
    /// report, or the up one vanishing, ends it.
    fn poll(&mut self) -> Result<Option<Report>, EngineError> {
        let dir = self.dir.as_deref().ok_or(EngineError::NotRunning)?;
        if helpers::read_report(dir, "down")?.is_some() {
            return Err(EngineError::RemoteFailure(
                classify_log(&read_log(dir))
                    .filter(|_| !self.up)
                    .unwrap_or(FailureCode::Transport),
            ));
        }
        let report = helpers::read_report(dir, "up")?;
        if report.is_none() && self.up {
            return Err(EngineError::RemoteFailure(FailureCode::Transport));
        }
        if let Some(report) = &report
            && !self.up
        {
            let address = report
                .addresses
                .iter()
                .find_map(|address| ipv4_server(*address))
                .ok_or(EngineError::InvalidConfiguration)?;
            let dropped = Kernel::new().and_then(|kernel| drop_peer(&kernel, &self.name, address));
            dropped.map_err(|error| {
                crate::log_error!(
                    "engine",
                    "The server's address could not be taken off the link: {error}."
                );
                EngineError::NotRunning
            })?;
            self.up = true;
            // The password is not needed once the link is up.
            let _ = std::fs::remove_file(dir.join("ppp-options"));
        }
        Ok(report)
    }
}

/// PPTP: pppd, which runs pptp as its pty.
pub(in crate::wireguard) struct Pptp {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    mtu: u16,
    pppd: Option<Helper>,
    link: Link,
}

impl Pptp {
    pub fn new(config: &Configuration) -> Result<Self, EngineError> {
        pppd()?;
        pptp()?;
        trusted_program(&[IP_UP])?;
        trusted_program(&[IP_DOWN])?;
        Ok(Self {
            username: config.username.clone(),
            password: config.password.clone(),
            mtu: config.profile.mtu().unwrap_or(1400),
            pppd: None,
            link: Link {
                dir: None,
                name: String::new(),
                up: false,
            },
        })
    }

    pub async fn start(&mut self, session: &Session<'_>) -> Result<Vec<ChildRecord>, EngineError> {
        let pty = format!("{} {} --nolaunchpppd", pptp()?.display(), session.server);
        let options = options(
            session.dir,
            session.link,
            &self.username,
            &self.password,
            self.mtu,
            Some(&pty),
        );
        let path = helpers::write_private(session.dir, "ppp-options", options.as_bytes())?;
        self.link.dir = Some(session.dir.to_path_buf());
        self.link.name = session.link.to_owned();
        let helper = helpers::spawn(
            &pppd()?,
            &[OsStr::new("file"), path.as_os_str()],
            &[],
            Launch::new(Role::Daemon),
        )?;
        let record = helper.record;
        self.pppd = Some(helper);
        Ok(vec![record])
    }

    pub async fn poll(&mut self) -> Result<Option<Report>, EngineError> {
        let pppd = self.pppd.as_mut().ok_or(EngineError::NotRunning)?;
        if let Some(status) = pppd.exited() {
            let dir = self.link.dir.as_deref().ok_or(EngineError::NotRunning)?;
            let code = if self.link.up {
                FailureCode::Transport
            } else {
                classify_log(&read_log(dir)).unwrap_or_else(|| classify_exit(status.code()))
            };
            return Err(EngineError::RemoteFailure(code));
        }
        self.link.poll()
    }

    pub async fn stop(&mut self) {
        if let Some(pppd) = &mut self.pppd {
            pppd.stop(Duration::from_secs(5)).await;
        }
    }
}

/// L2TP/IPsec: charon's transport-mode SA, then xl2tpd, which runs pppd.
pub(in crate::wireguard) struct L2tp {
    charon: Charon,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    mtu: u16,
    xl2tpd: Option<Helper>,
    dialled: bool,
    link: Link,
}

impl L2tp {
    pub fn new(config: &Configuration) -> Result<Self, EngineError> {
        pppd()?;
        xl2tpd()?;
        trusted_program(&[IP_UP])?;
        trusted_program(&[IP_DOWN])?;
        Ok(Self {
            charon: Charon::new(config)?,
            username: config.username.clone(),
            password: config.password.clone(),
            mtu: config.profile.mtu().unwrap_or(1400),
            xl2tpd: None,
            dialled: false,
            link: Link {
                dir: None,
                name: String::new(),
                up: false,
            },
        })
    }

    pub async fn start(&mut self, session: &Session<'_>) -> Result<Vec<ChildRecord>, EngineError> {
        let mut children = vec![self.charon.start(session).await?];
        let options = options(
            session.dir,
            session.link,
            &self.username,
            &self.password,
            self.mtu,
            None,
        );
        let ppp = helpers::write_private(session.dir, "ppp-options", options.as_bytes())?;
        let conf = helpers::write_private(
            session.dir,
            "xl2tpd.conf",
            xl2tpd_configuration(
                session.server,
                local_address(session.server, session.mark)?,
                &ppp,
            )
            .as_bytes(),
        )?;
        self.link.dir = Some(session.dir.to_path_buf());
        self.link.name = session.link.to_owned();
        let control = session.dir.join("l2tp-control");
        let pid = session.dir.join("xl2tpd.pid");
        let helper = helpers::spawn(
            &xl2tpd()?,
            &[
                OsStr::new("-D"),
                OsStr::new("-c"),
                conf.as_os_str(),
                OsStr::new("-C"),
                control.as_os_str(),
                OsStr::new("-p"),
                pid.as_os_str(),
            ],
            &[],
            Launch::new(Role::Dialer),
        )?;
        children.push(helper.record);
        self.xl2tpd = Some(helper);
        Ok(children)
    }

    pub async fn poll(&mut self) -> Result<Option<Report>, EngineError> {
        if !self.charon.poll()? {
            return Ok(None);
        }
        let xl2tpd = self.xl2tpd.as_mut().ok_or(EngineError::NotRunning)?;
        if xl2tpd.exited().is_some() {
            return Err(EngineError::RemoteFailure(if self.link.up {
                FailureCode::Transport
            } else {
                FailureCode::EngineFailed
            }));
        }
        if !self.dialled {
            let dir = self.link.dir.as_deref().ok_or(EngineError::NotRunning)?;
            dial(&dir.join("l2tp-control")).await?;
            self.dialled = true;
            return Ok(None);
        }
        // pppd ends on a rejected login without running ip-down, and xl2tpd
        // stays up: without this the attempt would time out as unreachable,
        // a failure the controller retries.
        if self.link.rejected() {
            return Err(EngineError::RemoteFailure(
                FailureCode::AuthenticationRejected,
            ));
        }
        self.link.poll()
    }

    pub async fn stop(&mut self) {
        // xl2tpd hangs up its pppd as it exits.
        if let Some(xl2tpd) = &mut self.xl2tpd {
            xl2tpd.stop(Duration::from_secs(5)).await;
        }
        self.charon.stop().await;
    }
}

/// Asks xl2tpd to connect, through its control FIFO.
async fn dial(control: &Path) -> Result<(), EngineError> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(control);
        match opened {
            Ok(mut fifo) => {
                use std::os::unix::fs::FileTypeExt;
                let metadata = fifo.metadata().map_err(|_| EngineError::NotRunning)?;
                if !metadata.file_type().is_fifo() {
                    return Err(EngineError::OwnershipChanged);
                }
                return fifo
                    .write_all(format!("c {LAC}\n").as_bytes())
                    .map_err(|_| EngineError::NotRunning);
            }
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await
            }
            Err(_) => return Err(EngineError::RemoteFailure(FailureCode::EngineFailed)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const LINK: &str = "mvpp0123456789a";
    const OWN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
    const SERVERS: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);

    /// One link as the kernel keeps it: while its peer is another address than
    /// its own, there is a route to the peer.
    struct OneLink {
        address: Ipv4Addr,
        peer: Cell<Ipv4Addr>,
        /// Takes the request without doing it.
        ignores: bool,
        refuses: bool,
    }

    impl OneLink {
        fn new(address: Ipv4Addr) -> Self {
            Self {
                address,
                peer: Cell::new(SERVERS),
                ignores: false,
                refuses: false,
            }
        }
        fn route(&self) -> Option<Ipv4Addr> {
            Some(self.peer.get()).filter(|peer| *peer != self.address)
        }
    }

    impl LinkAddresses for OneLink {
        fn set_peer(&self, link: &str, peer: Ipv4Addr) -> std::io::Result<()> {
            assert_eq!(link, LINK);
            if self.refuses {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            if !self.ignores {
                self.peer.set(peer);
            }
            Ok(())
        }
        fn address(&self, _: &str) -> std::io::Result<Ipv4Addr> {
            Ok(self.address)
        }
        fn peer(&self, _: &str) -> std::io::Result<Ipv4Addr> {
            Ok(self.peer.get())
        }
    }

    #[test]
    fn the_route_to_the_servers_address_goes_or_the_link_is_not_used() {
        let link = OneLink::new(OWN);
        assert_eq!(link.route(), Some(SERVERS));
        drop_peer(&link, LINK, OWN).unwrap();
        assert_eq!(link.route(), None);

        for link in [
            OneLink {
                refuses: true,
                ..OneLink::new(OWN)
            },
            OneLink {
                ignores: true,
                ..OneLink::new(OWN)
            },
            // The link got another address than the one reported.
            OneLink::new(Ipv4Addr::new(192, 0, 2, 8)),
        ] {
            assert!(drop_peer(&link, LINK, OWN).is_err());
        }
    }

    #[test]
    fn the_request_names_the_link_and_the_new_peer() {
        let request = peer_request(LINK, OWN).unwrap();
        let name: Vec<u8> = request.ifr_name.iter().map(|byte| *byte as u8).collect();
        assert_eq!(name, format!("{LINK}\0").into_bytes());
        // SAFETY: the union was zeroed and holds a sockaddr_in.
        let address = unsafe {
            (&raw const request.ifr_ifru)
                .cast::<libc::sockaddr_in>()
                .read_unaligned()
        };
        assert_eq!(i32::from(address.sin_family), libc::AF_INET);
        assert_eq!(address.sin_port, 0);
        assert_eq!(address.sin_addr.s_addr.to_ne_bytes(), OWN.octets());
    }

    #[test]
    fn a_link_without_a_peer_keeps_its_address() {
        // Loopback's address is its own peer: what `drop_peer` leaves.
        let kernel = Kernel::new().unwrap();
        assert_eq!(kernel.address("lo").unwrap(), Ipv4Addr::LOCALHOST);
        assert_eq!(kernel.peer("lo").unwrap(), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn a_link_that_is_gone_or_misnamed_is_refused() {
        let kernel = Kernel::new().unwrap();
        for name in ["", "mvpp0123456789ab", "mvppnotthere"] {
            assert!(drop_peer(&kernel, name, OWN).is_err(), "{name}");
        }
    }
}
