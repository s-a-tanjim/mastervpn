//! AnyConnect, GlobalProtect and Fortinet through the bundled OpenConnect
//! helper. UNVERIFIED on a real Mac: see the module root.
//!
//! The helper runs as a user of its own and holds no device: this service
//! owns the utun and moves the packets
//! ([`crate::remote_access_macos::openconnect`]). The helper ends when its
//! control stream does, so also after this service was killed. One that does
//! not is found by its user, which runs nothing else, and killed when the
//! service starts, before each attempt and after it. So nothing is recorded.
use super::Up;
use crate::{
    macos::{
        guard::{self, Guard},
        net,
        utun::Utun,
    },
    openconnect_session::start_message,
    remote_access::Request,
    remote_access_macos::openconnect::{self as plan, Account, AccountError, Client, Found, USER},
};
use ipnet::IpNet;
use mastervpn_core::{
    connection::model::FailureCode,
    model::UnavailableReason,
    openvpn::web_sign_in::{PageRefusal, SignInPage},
    remote_access::openconnect::channel::STOP_WAIT,
};
use std::{
    ffi::{CStr, CString},
    fs, io,
    mem::size_of,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::Path,
    ptr::null_mut,
    time::{Duration, Instant},
};
use tokio::process::Child;

const HELPER: &str = "/Library/PrivilegedHelperTools/mastervpn-openconnect/openconnect-helper";
const LIBRARY: &str = "/Library/PrivilegedHelperTools/mastervpn-openconnect/libopenconnect.5.dylib";
/// How long killed processes may take to go.
const KILL_WAIT: Duration = Duration::from_secs(2);

#[derive(Debug, thiserror::Error)]
enum NotReady {
    #[error("its helper is not installed")]
    NotInstalled,
    #[error("{0} is not a file that only root can change")]
    Untrusted(&'static str),
    #[error(transparent)]
    Account(#[from] AccountError),
}

/// The helper's user, once its files are known to be root's alone.
fn ready() -> Result<Account, NotReady> {
    if !Path::new(HELPER).exists() || !Path::new(LIBRARY).exists() {
        return Err(NotReady::NotInstalled);
    }
    for (file, mode) in [(HELPER, 0o111), (LIBRARY, 0)] {
        let program = fs::symlink_metadata(file)
            .is_ok_and(|metadata| metadata.is_file() && metadata.mode() & mode == mode);
        // The file, its directory and the one of all privileged helpers.
        if !program || !Path::new(file).ancestors().take(3).all(owned_by_root) {
            return Err(NotReady::Untrusted(file));
        }
    }
    Ok(account()?)
}

fn owned_by_root(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| {
        !metadata.is_symlink() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
    })
}

/// Why this Mac cannot run the helper; `None` when it can.
pub(super) fn unavailable() -> Option<UnavailableReason> {
    let error = ready().err()?;
    crate::log_warn!("service", "OpenConnect is unavailable: {error}.");
    Some(match error {
        // A package built without the helper brings neither.
        NotReady::NotInstalled | NotReady::Account(AccountError::Missing) => {
            UnavailableReason::NotInBuild
        }
        NotReady::Untrusted(_) | NotReady::Account(_) => UnavailableReason::EngineNotLoaded,
    })
}

/// Refuses an attempt that could not start its helper, before any guard.
pub(super) fn check() -> Result<(), FailureCode> {
    ready().map(|_| ()).map_err(|error| {
        crate::log_error!("engine", "OpenConnect cannot be used: {error}.");
        FailureCode::EngineFailed
    })
}

/// Looks the user up by name, and its group and memberships.
fn account() -> Result<Account, AccountError> {
    let name = CString::new(USER).map_err(|_| AccountError::Lookup)?;
    let mut text = [0; 16 * 1024];
    // SAFETY: a plain C struct that the call fills in.
    let mut user: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = null_mut();
    // SAFETY: live buffers of the stated length.
    let failed = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut user,
            text.as_mut_ptr(),
            text.len(),
            &mut found,
        )
    };
    match (failed, found.is_null()) {
        (0, false) => {}
        (0, true) => return Err(AccountError::Missing),
        _ => return Err(AccountError::Lookup),
    }
    let (uid, gid) = (user.pw_uid, user.pw_gid);

    Account::check(&Found {
        uid,
        gid,
        named_group: group(&name)?,
        groups: groups(&name, gid)?,
    })
}

/// The number of the group with this name.
fn group(name: &CStr) -> Result<Option<u32>, AccountError> {
    let mut text = [0; 16 * 1024];
    // SAFETY: a plain C struct that the call fills in.
    let mut group: libc::group = unsafe { std::mem::zeroed() };
    let mut found = null_mut();
    // SAFETY: live buffers of the stated length.
    let failed = unsafe {
        libc::getgrnam_r(
            name.as_ptr(),
            &mut group,
            text.as_mut_ptr(),
            text.len(),
            &mut found,
        )
    };
    match failed {
        0 => Ok((!found.is_null()).then_some(group.gr_gid)),
        _ => Err(AccountError::Lookup),
    }
}

/// Every group of the user, those that macOS computes included.
fn groups(name: &CStr, own: u32) -> Result<Vec<u32>, AccountError> {
    let mut groups = [0; 256];
    let mut count = groups.len() as libc::c_int;
    // SAFETY: a live buffer with room for `count` groups.
    let listed = unsafe {
        libc::getgrouplist(
            name.as_ptr(),
            own as libc::c_int,
            groups.as_mut_ptr(),
            &mut count,
        )
    };
    let count = usize::try_from(count).map_err(|_| AccountError::Lookup)?;
    if listed < 0 {
        return Err(AccountError::Lookup);
    }
    let groups = groups.get(..count).ok_or(AccountError::Lookup)?;
    Ok(groups.iter().map(|group| *group as u32).collect())
}

/// Kills every process of the helper's user and returns once none is left.
/// A user that is missing or not the package's runs nothing of ours.
pub(in crate::macos) async fn end_left() -> io::Result<()> {
    let uid = match account() {
        Ok(account) => account.uid(),
        Err(AccountError::Lookup) => return Err(io::Error::other(AccountError::Lookup)),
        Err(_) => return Ok(()),
    };
    let deadline = Instant::now() + KILL_WAIT;
    loop {
        let left = processes(uid)?;
        if left.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "{} processes of {USER} do not end",
                left.len()
            )));
        }
        for process in left {
            // SAFETY: scalar arguments. The process was the user's just now.
            unsafe { libc::kill(process, libc::SIGKILL) };
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The processes that run, or could run again, as the user.
fn processes(uid: u32) -> io::Result<Vec<libc::pid_t>> {
    /// `PROC_ALL_PIDS` of `sys/proc_info.h`.
    const ALL: u32 = 1;
    let mut pids: Vec<libc::pid_t> = vec![0; 4096];
    let count = loop {
        let size = pids.len() * size_of::<libc::pid_t>();
        // SAFETY: a live buffer of the stated size.
        let filled =
            unsafe { libc::proc_listpids(ALL, 0, pids.as_mut_ptr().cast(), size as libc::c_int) };
        match usize::try_from(filled) {
            // There is always this one.
            Err(_) | Ok(0) => return Err(io::Error::last_os_error()),
            Ok(filled) if filled < size => break filled / size_of::<libc::pid_t>(),
            // As many as fit: there may be more.
            Ok(_) => pids.resize(pids.len() * 2, 0),
        }
    };
    pids.truncate(count);
    pids.retain(|pid| *pid > 0 && is_of(*pid, uid));
    Ok(pids)
}

/// A process that is gone, or only waits to be collected, is no one's.
fn is_of(pid: libc::pid_t, uid: u32) -> bool {
    // SAFETY: a plain C struct that the call fills in.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: a live buffer of the stated size.
    let filled =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    filled == size
        && info.pbi_status != libc::SZOMB
        && [info.pbi_uid, info.pbi_ruid, info.pbi_svuid].contains(&uid)
}

pub(super) struct OpenConnect {
    /// Dropped once the client's thread has ended, and the device with it.
    utun: Option<Utun>,
    interface: String,
    client: Client,
    helper: Child,
    addressed: bool,
}

impl OpenConnect {
    /// Creates the utun and starts the helper. The server must already be
    /// routed around the tunnel, and passed by the guard for the helper's
    /// user; no process of that user may run.
    pub async fn start(config: &Request, server: IpAddr) -> Result<Self, FailureCode> {
        let account = ready().map_err(|error| {
            crate::log_error!("engine", "OpenConnect cannot be used: {error}.");
            FailureCode::EngineFailed
        })?;
        let failed = |error: io::Error| {
            crate::log_error!("engine", "Starting the OpenConnect helper failed: {error}");
            FailureCode::EngineFailed
        };
        // The helper binds its connections to it: a tunnel is never a way out.
        let outside = net::route_to(server)
            .await
            .map_err(failed)?
            .map(|route| route.interface)
            .filter(|interface| !net::carried_by_tunnel(interface))
            .ok_or(FailureCode::PeerUnreachable)?;
        let outside = net::interface_index(&outside).map_err(failed)?;
        let message = start_message(config, server, outside).map_err(|refused| {
            crate::log_error!("engine", "{refused}");
            FailureCode::UnsupportedConfiguration
        })?;
        let utun = Utun::create().map_err(failed)?;
        let device = utun.fd().try_clone().map_err(failed)?;
        let (channel, ends) = plan::channel().map_err(failed)?;
        let helper = plan::spawn(Path::new(HELPER), account, ends).map_err(failed)?;
        Ok(Self {
            interface: utun.name().to_owned(),
            utun: Some(utun),
            client: Client::start(channel, message, &config.profile, device).map_err(failed)?,
            helper,
            addressed: false,
        })
    }

    /// The page the server wants the user to sign in at.
    pub fn page(&self) -> Option<Result<SignInPage, PageRefusal>> {
        self.client.page()
    }

    /// What `code` means for an attempt that got this far.
    pub fn settled(&self, code: FailureCode) -> FailureCode {
        self.client.settled(code)
    }

    /// Whether the server assigned the tunnel's addresses.
    pub fn assigned(&self) -> Result<bool, FailureCode> {
        Ok(self.client.link()?.is_some())
    }

    /// The domains the server names as its own.
    pub fn domains(&self) -> Result<Vec<String>, FailureCode> {
        Ok(self
            .client
            .link()?
            .map(|link| link.domains)
            .unwrap_or_default())
    }

    /// The link once the server assigned it, addressed behind `guard`'s
    /// blocks for that; `None` before.
    pub async fn poll(&mut self, guard: Option<&mut Guard>) -> Result<Option<Up>, FailureCode> {
        let Some(link) = self.client.link()? else {
            return Ok(None);
        };
        if link.addresses.is_empty() {
            crate::log_error!(
                "engine",
                "The server assigned no address the tunnel can use."
            );
            return Err(FailureCode::UnsupportedConfiguration);
        }
        if !self.addressed {
            let addresses: Vec<IpNet> = link.addresses.iter().copied().map(IpNet::from).collect();
            guard::protect_link(guard, &self.interface, link.addresses.clone()).await?;
            net::configure_interface(&self.interface, &addresses, link.mtu)
                .await
                .map_err(|error| {
                    crate::log_error!("engine", "Addressing {} failed: {error}", self.interface);
                    FailureCode::EngineFailed
                })?;
            self.addressed = true;
        }
        Ok(Some(Up {
            links: link
                .addresses
                .iter()
                .map(|address| (self.interface.clone(), *address))
                .collect(),
            dns: link.dns,
        }))
    }

    /// Whether the session still runs.
    pub fn alive(&self) -> Result<(), FailureCode> {
        match self.client.link()? {
            Some(_) => Ok(()),
            None => Err(FailureCode::Transport),
        }
    }

    /// Whether the helper lost the server and reconnects by itself.
    pub fn reconnecting(&self) -> bool {
        self.client.reconnecting()
    }

    pub fn counters(&self) -> (u64, u64) {
        self.client.counters()
    }

    /// Has the helper log out, then ends it and whatever its user still runs.
    pub async fn stop(&mut self) -> io::Result<()> {
        let given = tokio::time::Instant::now() + STOP_WAIT;
        self.client.ask_to_stop();
        self.client.join().await;
        self.utun = None;
        let ended = tokio::time::timeout_at(given, self.helper.wait()).await;
        if ended.is_err()
            && let Some(group) = self.helper.id()
        {
            crate::log_warn!(
                "engine",
                "The OpenConnect helper did not end and was killed."
            );
            // SAFETY: scalar arguments. Not collected yet, so the number is
            // still that of the helper's own group.
            unsafe { libc::killpg(group as libc::pid_t, libc::SIGKILL) };
            tokio::time::timeout(KILL_WAIT, self.helper.wait()).await??;
        }
        end_left().await
    }
}
