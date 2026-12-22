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
use std::{
    ffi::OsStr,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

const LAC: &str = "mastervpn";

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
/// character, so quoting them is enough.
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
    let mut text = Zeroizing::new(format!(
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
    ));
    if let Some(pty) = pty {
        text.push_str(&format!("pty \"{pty}\"\nnodetach\n"));
    }
    text.push_str(&format!("name \"{username}\"\npassword \"{password}\"\n"));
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
    use std::os::fd::AsRawFd;
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|_| EngineError::NotRunning)?;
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

/// The failure pppd's log describes. The authentication texts are pppd
/// 2.4.9's, checked against a live server ("MS-CHAP authentication failed:
/// Access denied", "CHAP authentication failed"); the rest are UNVERIFIED.
pub(super) fn classify_log(log: &str) -> Option<FailureCode> {
    let has = |needles: &[&str]| needles.iter().any(|needle| log.contains(needle));
    // Not a bare "MS-CHAP": pppd also logs "MS-CHAP authentication succeeded".
    if has(&["authentication failed", "Authentication failed"]) {
        Some(FailureCode::AuthenticationRejected)
    } else if has(&[
        "MPPE required",
        "Couldn't negotiate",
        "No network protocols",
    ]) {
        Some(FailureCode::UnsupportedConfiguration)
    } else if has(&["LCP: timeout", "Connection terminated", "Modem hangup"]) {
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

/// Watches the hook's reports for a PPP link.
struct Link {
    dir: Option<PathBuf>,
    up: bool,
}

impl Link {
    /// A refused login on a link that never came up.
    fn rejected(&self) -> bool {
        !self.up && self.dir.as_deref().is_some_and(login_rejected)
    }

    /// The report once up; a down report, or the up one vanishing, ends it.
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
        if report.is_some() && !self.up {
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
