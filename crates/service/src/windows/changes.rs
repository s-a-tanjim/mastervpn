//! Interface, address and route change notices, and resumes from sleep.
//!
//! Best-effort wake-ups only, like the Linux netlink monitor: the executor's
//! heartbeat and full policy checks stay authoritative. Callbacks run on a
//! system thread, so they do nothing but nudge a watch channel, which a task
//! passes on at a limited rate.
use std::{ffi::c_void, io, ptr, sync::LazyLock};
use tokio::{sync::watch, task::JoinHandle};
use windows_sys::Win32::{
    Foundation::{HANDLE, NO_ERROR},
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
        NotifyUnicastIpAddressChange,
    },
    Networking::WinSock::AF_UNSPEC,
};

/// Resumes from sleep, told by the service control handler.
static RESUMES: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::channel(()).0);

pub(super) fn notify_resume() {
    RESUMES.send_replace(());
}

/// Wakes once or more after each resume from now on.
pub(crate) fn resumes() -> watch::Receiver<()> {
    RESUMES.subscribe()
}

pub struct Monitor {
    changes: watch::Receiver<()>,
    /// Passes the callbacks' notices on. Ends once the sender below is gone.
    _pacer: JoinHandle<()>,
    handles: Vec<HANDLE>,
    /// Owned by the callbacks until every registration is cancelled.
    sender: *mut watch::Sender<()>,
}

// SAFETY: the handles are opaque registrations and the sender is only touched
// by the callbacks (which only call the thread-safe `send_replace`) and by Drop
// after the registrations are cancelled.
unsafe impl Send for Monitor {}

fn nudge(context: *const c_void) {
    // SAFETY: `context` is the leaked sender, which outlives every registration.
    let sender = unsafe { &*context.cast::<watch::Sender<()>>() };
    sender.send_replace(());
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    nudge(context);
}

unsafe extern "system" fn address_changed(
    context: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    nudge(context);
}

unsafe extern "system" fn route_changed(
    context: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    nudge(context);
}

impl Monitor {
    pub fn start() -> io::Result<Self> {
        let (sender, notices) = watch::channel(());
        let (paced, changes) = watch::channel(());
        let sender = Box::into_raw(Box::new(sender));
        let mut monitor = Self {
            changes,
            _pacer: tokio::spawn(crate::changes::pace(notices, paced)),
            handles: Vec::new(),
            sender,
        };
        let context = sender.cast_const().cast::<c_void>();
        let mut register = |call: &dyn Fn(*mut HANDLE) -> u32| -> io::Result<()> {
            let mut handle: HANDLE = ptr::null_mut();
            match call(&mut handle) {
                NO_ERROR => {
                    monitor.handles.push(handle);
                    Ok(())
                }
                code => Err(io::Error::from_raw_os_error(code as i32)),
            }
        };
        // SAFETY: the callbacks match their notification signatures and the
        // context stays valid until Drop has cancelled all of them.
        register(&|handle| unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_changed), context, false, handle)
        })?;
        register(&|handle| unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_changed), context, false, handle)
        })?;
        register(&|handle| unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(route_changed), context, false, handle)
        })?;
        Ok(monitor)
    }

    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.clone()
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            // Blocks until a running callback returns, so none can outlive us.
            // SAFETY: each handle came from a successful registration.
            unsafe { CancelMibChangeNotify2(handle) };
        }
        // SAFETY: no callback can run any more; reclaim the leaked sender.
        drop(unsafe { Box::from_raw(self.sender) });
    }
}
