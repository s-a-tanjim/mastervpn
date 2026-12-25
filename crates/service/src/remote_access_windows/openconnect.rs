//! Decisions of the Windows AnyConnect, GlobalProtect and Fortinet engine
//! (`windows/openconnect.rs`) that need no Windows call: what the helper's
//! service must be, its pipes, and the order of a start and of an end. What
//! macOS decides alike is in [`crate::openconnect_session`].
use mastervpn_core::{
    connection::model::FailureCode,
    remote_access::openconnect::channel::{STOP, STOP_WAIT},
};
use std::{io, time::Duration};

/// The helper's Windows service, which the installer creates
/// (`packaging/windows/openconnect-fragment.wxs`).
pub const SERVICE: &str = "MasterVPNOpenConnect";
const ACCOUNT: &str = r"NT SERVICE\MasterVPNOpenConnect";
/// [`ACCOUNT`]'s SID: `S-1-5-80` and the SHA-1 of the service's name.
pub const ACCOUNT_SID: &str = "S-1-5-80-1166542482-2928118301-2801507826-695346266-3300422865";
/// The one privilege the service may have.
const PRIVILEGE: &str = "SeChangeNotifyPrivilege";
/// The helper, from the directory of `mastervpn-service.exe`.
pub const PROGRAM: &str = r"openconnect\openconnect-helper.exe";
/// The library the helper loads from beside it.
pub const LIBRARY: &str = r"openconnect\libopenconnect-5.dll";

/// How Windows has the helper's service, as its configuration says.
pub struct Installed {
    pub own_process: bool,
    pub account: String,
    /// The command line it is started with.
    pub command: String,
    pub restricted: bool,
    pub privileges: Vec<String>,
}

impl Installed {
    /// What an install that is broken or only half rolled back has wrong. The
    /// helper would then run with more rights than it may have.
    pub fn fault(&self, is_ours: impl FnOnce(&str) -> bool) -> Option<&'static str> {
        if !self.own_process {
            Some("shares its process")
        } else if !self.account.eq_ignore_ascii_case(ACCOUNT) {
            Some("runs as another account")
        } else if !self.restricted {
            Some("has no restricted SID")
        } else if self.privileges != [PRIVILEGE] {
            Some("has other privileges")
        } else if !program(&self.command).is_some_and(is_ours) {
            Some("starts another program")
        } else {
            None
        }
    }
}

/// The program of a command line that names nothing else. Without quotes,
/// Windows would first try the part before a space.
fn program(command: &str) -> Option<&str> {
    match command.strip_prefix('"') {
        Some(rest) => rest.strip_suffix('"').filter(|path| !path.contains('"')),
        None => Some(command).filter(|path| !path.contains([' ', '"'])),
    }
    .filter(|path| !path.is_empty())
}

/// The control and the packet pipe of the attempt `id`, 32 hex digits.
pub fn pipe_names(id: &str) -> [String; 2] {
    ["control", "packets"].map(|name| format!(r"\\.\pipe\MasterVPN-openconnect-{id}-{name}"))
}

/// LocalSystem, and the helper with `FILE_GENERIC_READ | FILE_GENERIC_WRITE`.
/// The latter would allow another instance of the pipe, of which there can be
/// only one.
pub fn pipe_sddl() -> String {
    format!("D:P(A;;GA;;;SY)(A;;0x12019f;;;{ACCOUNT_SID})")
}

/// Why the helper's service cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum Unfit {
    #[error("This package was built without the OpenConnect helper.")]
    Missing,
    #[error("The OpenConnect helper's service {0}. Install MasterVPN again.")]
    Changed(&'static str),
    #[error("The OpenConnect helper's service could not be read: {0}")]
    Unread(io::Error),
    #[error("The OpenConnect helper is not started: {0}. Install MasterVPN again.")]
    Untrusted(io::Error),
}

/// Why a step of [`Helper`] ended early: the user or the service gave the
/// attempt up, which is no failure.
#[derive(Debug, thiserror::Error)]
#[error("it was given up")]
pub struct GivenUp;

fn is_given_up(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|error| error.is::<GivenUp>())
}

#[derive(Debug, thiserror::Error)]
pub enum NotStarted {
    #[error("The OpenConnect helper was not started: the attempt was given up.")]
    GivenUp,
    #[error(transparent)]
    Unfit(#[from] Unfit),
    #[error("The OpenConnect helper was not started: {0} failed: {1}")]
    Step(&'static str, io::Error),
    #[error("The OpenConnect helper was not started: another program opened its pipes.")]
    Stranger,
}

impl NotStarted {
    pub fn failure(&self) -> FailureCode {
        match self {
            Self::GivenUp => FailureCode::ControllerStopped,
            Self::Unfit(_) => FailureCode::UnsupportedConfiguration,
            Self::Step(..) | Self::Stranger => FailureCode::EngineFailed,
        }
    }
}

/// The helper of one attempt, as [`start`] and [`end`] handle it.
pub trait Helper {
    /// Waits, within limits, for a start of the service that is under way.
    /// Fails with [`GivenUp`] if the attempt is given up meanwhile.
    fn await_start(&mut self) -> io::Result<()>;
    /// Whether Windows was asked to start the service for this attempt, so
    /// that what runs may be the attempt's own.
    fn started(&self) -> bool;
    /// Ends whatever runs as the helper's service and sees it stopped.
    fn stop_service(&mut self) -> io::Result<()>;
    fn check_service(&mut self) -> Result<(), Unfit>;
    /// Makes both pipes, each the first and only one of its name.
    fn create_pipes(&mut self) -> io::Result<()>;
    /// Starts the service and keeps hold of its process, whose id it returns.
    fn start_service(&mut self) -> io::Result<u32>;
    /// The held process runs the installed helper.
    fn check_program(&mut self) -> io::Result<()>;
    /// Puts the held process in a job of its own and reads that back.
    fn confine(&mut self) -> io::Result<()>;
    /// The process ids at the other ends of the pipes, once both are open.
    fn clients(&mut self) -> io::Result<[u32; 2]>;
    /// The process the service has now.
    fn service_process(&mut self) -> io::Result<u32>;
    fn send(&mut self, message: &[u8]) -> io::Result<()>;
    /// Waits for the held process to end, no longer than `limit`.
    fn wait_exit(&mut self, limit: Duration);
    /// Closes the job, which kills what is in it, and both pipes.
    fn close(&mut self);
}

/// Starts the helper with `message`, which holds the user's secrets: it is
/// sent only to the installed helper, once that is confined. After an error
/// nothing of the helper is left, or it says so.
pub fn start(helper: &mut impl Helper, message: &[u8]) -> Result<(), NotStarted> {
    let result = start_steps(helper, message);
    if result.is_err() {
        helper.close();
        if let Err(error) = stop(helper)
            && !is_given_up(&error)
        {
            crate::log_error!("engine", "The OpenConnect helper did not stop: {error}");
        }
    }
    result
}

fn start_steps(helper: &mut impl Helper, message: &[u8]) -> Result<(), NotStarted> {
    let step = |name| {
        move |error| {
            if is_given_up(&error) {
                NotStarted::GivenUp
            } else {
                NotStarted::Step(name, error)
            }
        }
    };
    stop(helper).map_err(step("stopping an earlier one"))?;
    helper.check_service()?;
    helper.create_pipes().map_err(step("making its pipes"))?;
    let process = helper
        .start_service()
        .map_err(step("starting its service"))?;
    helper
        .check_program()
        .map_err(step("checking its program"))?;
    helper.confine().map_err(step("confining it"))?;
    let clients = helper.clients().map_err(step("waiting for its pipes"))?;
    let current = helper
        .service_process()
        .map_err(step("reading its service"))?;
    if clients != [process; 2] || current != process {
        return Err(NotStarted::Stranger);
    }
    helper.send(message).map_err(step("telling it what to do"))
}

/// Ends whatever runs as the helper's service, but lets a start that is under
/// way come to its end first: Windows refuses to stop the service until then.
///
/// An attempt that is given up leaves such a start alone, with [`GivenUp`],
/// unless it is its own. The installer's has no attempt's id, and one of a
/// crashed run finds no pipes: either ends by itself, and a helper that is
/// still starting was never sent anything.
fn stop(helper: &mut impl Helper) -> io::Result<()> {
    match helper.await_start() {
        Err(error) if is_given_up(&error) && helper.started() => {}
        waited => waited?,
    }
    helper.stop_service()
}

/// Ends the helper: it is asked to log out, killed when it takes too long, and
/// seen stopped.
pub fn end(helper: &mut impl Helper) -> io::Result<()> {
    // It may have ended already, with its pipes.
    if helper.send(&STOP).is_ok() {
        helper.wait_exit(STOP_WAIT);
    }
    helper.close();
    stop(helper)
}

#[cfg(test)]
mod tests;
