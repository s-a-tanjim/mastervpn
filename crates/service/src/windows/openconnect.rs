//! AnyConnect, GlobalProtect and Fortinet through the OpenConnect helper.
//!
//! The helper (`helpers/openconnect`, its channel in `channel.h`) parses
//! everything these servers send. It is a service of its own under a virtual
//! account without privileges, in a job that allows it no other process, and
//! it never holds the tunnel's adapter: this module owns that and passes each
//! packet on after a check. [`super::remote`] runs the session around it, with
//! the guard, routes and DNS of the other remote-access protocols.
//!
//! What needs no Windows call is in
//! [`crate::remote_access_windows::openconnect`], the order of a start and of
//! an end included.
//!
//! Threads: one reads the helper's messages; two carry packets once the guard
//! permits the adapter. They end with their pipes, and are joined before the
//! adapter goes.
use super::{
    dll::beside_executable,
    net,
    pipe::Descriptor,
    sign_in::{Computer, Window},
    wintun,
};
use crate::{
    clock::boot_time,
    openconnect_channel::{Message, Reader},
    remote_access::Request,
    remote_access_windows::openconnect::{
        self as plan, Helper as _, Installed, Link, NotStarted, SERVICE, Unfit,
    },
    sign_in_windows::Health,
    web_sign_in_step::{Event as Turn, Standing, Step, step},
};
use mastervpn_core::{
    connection::model::FailureCode,
    openvpn::web_sign_in::{PageRefusal, SignInPage, SignInRequest},
    remote_access::openconnect::TunnelReport,
};
use std::{
    ffi::c_void,
    io, mem,
    net::IpAddr,
    num::NonZeroU32,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
    ptr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use windows_service::{
    service::{Service, ServiceAccess, ServiceState, ServiceType},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, ERROR_SERVICE_DOES_NOT_EXIST,
            GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        NetworkManagement::Ndis::NET_LUID_LH,
        Networking::WinSock::{AF_INET, AF_INET6},
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile,
            WriteFile,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                QueryInformationJobObject, SetInformationJobObject,
            },
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
                PIPE_READMODE_BYTE, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_TYPE_BYTE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
            },
            Services::{
                QueryServiceConfig2W, SERVICE_CONFIG, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
                SERVICE_CONFIG_SERVICE_SID_INFO,
            },
            Threading::{
                CreateEventW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
                PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, SetEvent,
                TerminateProcess, WaitForMultipleObjects, WaitForSingleObject,
            },
        },
    },
    core::BOOL,
};

/// `winnt.h`; `windows-sys` lacks it.
const SERVICE_SID_TYPE_RESTRICTED: u32 = 3;
const ADAPTER_NAME: &str = "MasterVPN OpenConnect";
/// The service, and both of its pipes, must be there by then.
const START_WAIT: Duration = Duration::from_secs(10);
/// How long the service may take to stop before it is killed, and then again
/// until it is seen stopped.
const STOP_WAIT: Duration = Duration::from_secs(5);
const LOOK_AGAIN: Duration = Duration::from_millis(50);
/// Between looks at whether the start was given up.
const WAIT_SLICE: Duration = Duration::from_millis(200);
const PIPE_BUFFER: u32 = 256 * 1024;
/// No IP packet is longer.
const LONGEST_PACKET: usize = 65_536;
/// How long the helper's last message may come after its packets ended.
const LAST_WORD: Duration = Duration::from_secs(1);
/// How often other VPNs and an open window are checked during a sign-in.
const HELD_CHECK: Duration = Duration::from_secs(1);

/// The installed helper.
pub fn program() -> io::Result<PathBuf> {
    beside_executable(plan::PROGRAM)
}

/// Whether the helper's service is there and as the installer made it.
pub fn check_installed() -> Result<(), Unfit> {
    let service = open_service(ServiceAccess::QUERY_CONFIG)
        .map_err(Unfit::Unread)?
        .ok_or(Unfit::Missing)?;
    let installed = installed(&service).map_err(Unfit::Unread)?;
    let program = program().map_err(Unfit::Unread)?;
    match installed.fault(|path| same_file(Path::new(path), &program)) {
        Some(fault) => Err(Unfit::Changed(fault)),
        None => Ok(()),
    }
}

fn from_service(error: windows_service::Error) -> io::Error {
    match error {
        windows_service::Error::Winapi(error) => error,
        error => io::Error::other(error),
    }
}

/// `None` when no such service is installed.
fn open_service(access: ServiceAccess) -> io::Result<Option<Service>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(from_service)?;
    match manager.open_service(SERVICE, access).map_err(from_service) {
        Ok(service) => Ok(Some(service)),
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => Ok(None),
        Err(error) => Err(error),
    }
}

fn installed(service: &Service) -> io::Result<Installed> {
    let config = service.query_config().map_err(from_service)?;
    let sid_type = query_config2(service, SERVICE_CONFIG_SERVICE_SID_INFO)?;
    Ok(Installed {
        own_process: config.service_type == ServiceType::OWN_PROCESS,
        account: config
            .account_name
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        command: config.executable_path.to_string_lossy().into_owned(),
        restricted: sid_type[0] as u32 == SERVICE_SID_TYPE_RESTRICTED,
        privileges: privileges(&query_config2(
            service,
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
        )?),
    })
}

/// One level of the service's configuration, aligned for its structure.
fn query_config2(service: &Service, level: SERVICE_CONFIG) -> io::Result<Vec<u64>> {
    // "The maximum size of this array is 8K bytes."
    let mut buffer = vec![0u64; 1024];
    let mut needed = 0;
    // SAFETY: a live service handle and a buffer of the size given.
    let read = unsafe {
        QueryServiceConfig2W(
            service.raw_handle(),
            level,
            buffer.as_mut_ptr().cast(),
            mem::size_of_val(buffer.as_slice()) as u32,
            &mut needed,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

/// The names in `SERVICE_REQUIRED_PRIVILEGES_INFOW`: its pointer leads to a
/// list further on in the same buffer.
fn privileges(buffer: &[u64]) -> Vec<String> {
    let list = buffer[0] as usize;
    if list == 0 {
        return Vec::new();
    }
    let start = buffer.as_ptr() as usize;
    let Some(skipped) = list.checked_sub(start) else {
        return Vec::new();
    };
    // SAFETY: the same memory as 16-bit units, which every value is valid for.
    let units =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u16>(), buffer.len() * 4) };
    units
        .get(skipped / 2..)
        .unwrap_or_default()
        .split(|unit| *unit == 0)
        .take_while(|name| !name.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// Whether both paths lead to one file; case, short names and links differ.
fn same_file(one: &Path, other: &Path) -> bool {
    match (one.canonicalize(), other.canonicalize()) {
        (Ok(one), Ok(other)) => one == other,
        _ => false,
    }
}

/// Ends whatever runs as the helper's service, one left by an earlier run
/// included, and sees it stopped.
pub fn stop_service() -> io::Result<()> {
    let Some(service) = open_service(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)? else {
        return Ok(());
    };
    let started = Instant::now();
    loop {
        let status = service.query_status().map_err(from_service)?;
        if status.current_state == ServiceState::Stopped {
            return Ok(());
        }
        if started.elapsed() >= 2 * STOP_WAIT {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the helper's service did not stop",
            ));
        }
        // Refused while it starts, so it is asked again.
        let _ = service.stop();
        if started.elapsed() >= STOP_WAIT
            && let Some(id) = status.process_id
            && let Ok(process) = open_process(id)
        {
            // SAFETY: a live handle with the right to do so.
            unsafe { TerminateProcess(process.0, 1) };
        }
        std::thread::sleep(LOOK_AGAIN);
    }
}

/// An owned kernel handle.
struct Handle(HANDLE);

// SAFETY: a kernel handle has no thread affinity.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    fn new(handle: HANDLE) -> io::Result<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: returned by Windows and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn checked(result: BOOL) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_process(id: u32) -> io::Result<Handle> {
    let access = PROCESS_QUERY_LIMITED_INFORMATION
        | PROCESS_SET_QUOTA
        | PROCESS_TERMINATE
        | PROCESS_SYNCHRONIZE;
    // SAFETY: plain Win32 call; the result is checked.
    Handle::new(unsafe { OpenProcess(access, 0, id) })
}

/// A manual-reset event.
struct Event(Handle);

impl Event {
    fn new() -> io::Result<Self> {
        // SAFETY: a manual-reset event without name or attributes.
        Handle::new(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) }).map(Self)
    }

    fn set(&self) {
        // SAFETY: a live event.
        unsafe { SetEvent(self.0.0) };
    }

    fn is_set(&self) -> bool {
        // SAFETY: a live event, not waited for.
        unsafe { WaitForSingleObject(self.0.0, 0) == WAIT_OBJECT_0 }
    }
}

fn millis(limit: Option<Duration>) -> u32 {
    // INFINITE
    limit.map_or(u32::MAX, |limit| limit.as_millis() as u32)
}

/// The first of `handles` that is signalled; `None` when time ran out.
fn wait_any(handles: &[HANDLE], limit: Option<Duration>) -> io::Result<Option<usize>> {
    // SAFETY: live handles, as many as said.
    let woken =
        unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, millis(limit)) };
    match woken {
        WAIT_FAILED => Err(io::Error::last_os_error()),
        WAIT_TIMEOUT => Ok(None),
        index => Ok(Some((index - WAIT_OBJECT_0) as usize)),
    }
}

/// The service's end of one of the helper's pipes.
struct Pipe(Handle);

/// Ends an operation early.
struct Until<'a> {
    halt: &'a Event,
    limit: Option<Duration>,
}

impl Pipe {
    fn create(name: &str, messages: bool, descriptor: &Descriptor) -> io::Result<Self> {
        let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let attributes = SECURITY_ATTRIBUTES {
            nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.raw(),
            bInheritHandle: 0,
        };
        let mode = if messages {
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE
        } else {
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE
        };
        // SAFETY: a NUL-terminated name, and attributes that outlive the call.
        Handle::new(unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                mode | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &attributes,
            )
        })
        .map(Self)
    }

    /// Runs one overlapped operation to its end, so that nothing of it is left
    /// to Windows when this returns. `done` belongs to the calling thread.
    fn run(
        &self,
        done: &Event,
        until: &Until<'_>,
        begin: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL,
    ) -> io::Result<usize> {
        // SAFETY: an all-zero record is valid; only its event is set.
        let mut record: OVERLAPPED = unsafe { mem::zeroed() };
        record.hEvent = done.0.0;
        let record = &raw mut record;
        let mut cut = false;
        if begin(self.0.0, record) == 0 {
            // SAFETY: plain Win32 call, right after the one that failed.
            let code = unsafe { GetLastError() };
            if code != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            if !matches!(
                wait_any(&[done.0.0, until.halt.0.0], until.limit),
                Ok(Some(0))
            ) {
                cut = true;
                // SAFETY: this handle's own operation, waited for below.
                unsafe { CancelIoEx(self.0.0, record) };
            }
        }
        let mut moved = 0;
        // SAFETY: the operation was begun with this record, which lives until
        // Windows is done with it.
        match checked(unsafe { GetOverlappedResult(self.0.0, record, &mut moved, 1) }) {
            Ok(()) => Ok(moved as usize),
            Err(_) if cut => Err(io::ErrorKind::TimedOut.into()),
            Err(error) => Err(error),
        }
    }

    fn connect(&self, done: &Event, until: &Until<'_>) -> io::Result<()> {
        // SAFETY: `run` keeps the record alive until the operation ended.
        match self.run(done, until, |pipe, record| unsafe {
            ConnectNamedPipe(pipe, record)
        }) {
            Err(error) if error.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) => Err(error),
            _ => Ok(()),
        }
    }

    fn read(&self, buffer: &mut [u8], done: &Event, until: &Until<'_>) -> io::Result<usize> {
        let (start, length) = (buffer.as_mut_ptr(), buffer.len() as u32);
        // SAFETY: as in `connect`, and so for the borrowed buffer.
        self.run(done, until, |pipe, record| unsafe {
            ReadFile(pipe, start, length, ptr::null_mut(), record)
        })
    }

    /// Writes all of it, or fails.
    fn write(&self, bytes: &[u8], done: &Event, until: &Until<'_>) -> io::Result<()> {
        // SAFETY: as in `read`.
        let written = self.run(done, until, |pipe, record| unsafe {
            WriteFile(
                pipe,
                bytes.as_ptr(),
                bytes.len() as u32,
                ptr::null_mut(),
                record,
            )
        })?;
        if written != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    fn client(&self) -> io::Result<u32> {
        let mut id = 0;
        // SAFETY: a live pipe and a valid out-pointer.
        checked(unsafe { GetNamedPipeClientProcessId(self.0.0, &mut id) })?;
        Ok(id)
    }
}

/// What the helper has said so far.
#[derive(Default)]
struct Told {
    reached: bool,
    page: Option<Result<SignInPage, PageRefusal>>,
    tunnel: Option<TunnelReport>,
    /// Why there is no more to come.
    failed: Option<FailureCode>,
}

fn lock(told: &Mutex<Told>) -> MutexGuard<'_, Told> {
    told.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reads the helper's messages until it ends, breaks the protocol or is ended.
fn listen(pipe: &Pipe, halt: &Event, told: &Mutex<Told>, browser: bool) {
    let mut reader = Reader::new(browser);
    let mut buffer = [0; 4096];
    let broken = 'said: {
        let Ok(done) = Event::new() else {
            break 'said None;
        };
        let until = Until { halt, limit: None };
        loop {
            // The end of the stream is an error on a pipe.
            let mut input = match pipe.read(&mut buffer, &done, &until) {
                Ok(length) => &buffer[..length],
                Err(_) if halt.is_set() => return,
                Err(_) => break 'said reader.finish().err(),
            };
            loop {
                match reader.next(&mut input) {
                    Ok(None) => break,
                    Ok(Some(Message::Reached)) => lock(told).reached = true,
                    Ok(Some(Message::SignIn(page))) => lock(told).page = Some(page),
                    Ok(Some(Message::Tunnel(tunnel))) => lock(told).tunnel = Some(tunnel),
                    Ok(Some(Message::Ended { status, failure })) => {
                        crate::log_info!("engine", "The OpenConnect helper ended: {status:?}.");
                        lock(told).failed = Some(failure);
                        return;
                    }
                    Err(malformed) => break 'said Some(malformed),
                }
            }
        }
    };
    if let Some(malformed) = broken {
        crate::log_error!("engine", "{malformed}");
    }
    let mut told = lock(told);
    told.failed = Some(if told.tunnel.is_some() {
        FailureCode::Transport
    } else {
        FailureCode::EngineFailed
    });
}

/// The helper of one attempt.
struct Process {
    /// Names the attempt's pipes, and is all the service is started with.
    id: String,
    program: PathBuf,
    /// The control and the packet pipe.
    pipes: Option<[Arc<Pipe>; 2]>,
    process: Option<Handle>,
    /// Closing it kills the helper, also when this service dies.
    job: Option<Handle>,
    /// The user or the service gives the attempt up.
    cancel: watch::Receiver<bool>,
    /// Ends what waits for the control pipe.
    halt: Arc<Event>,
    /// For the operations [`plan::start`] and [`plan::end`] run one by one.
    done: Event,
    listener: Option<JoinHandle<()>>,
}

impl Process {
    fn new(cancel: watch::Receiver<bool>) -> io::Result<Self> {
        Ok(Self {
            id: uuid::Uuid::new_v4().simple().to_string(),
            program: program()?,
            pipes: None,
            process: None,
            job: None,
            cancel,
            halt: Arc::new(Event::new()?),
            done: Event::new()?,
            listener: None,
        })
    }

    fn pipes(&self) -> io::Result<&[Arc<Pipe>; 2]> {
        self.pipes
            .as_ref()
            .ok_or_else(|| io::Error::other("its pipes are closed"))
    }

    fn held(&self) -> io::Result<HANDLE> {
        let process = self.process.as_ref();
        process
            .map(|process| process.0)
            .ok_or_else(|| io::Error::other("it does not run"))
    }

    /// Fails once the start took too long, was given up, or is for nothing.
    fn still_wanted(&self, deadline: Instant) -> io::Result<()> {
        if *self.cancel.borrow() {
            Err(io::Error::other("it was given up"))
        } else if Instant::now() >= deadline {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(())
        }
    }
}

impl plan::Helper for Process {
    fn stop_service(&mut self) -> io::Result<()> {
        stop_service()
    }

    fn check_service(&mut self) -> Result<(), Unfit> {
        check_installed()
    }

    fn create_pipes(&mut self) -> io::Result<()> {
        let descriptor = Descriptor::from_sddl(&plan::pipe_sddl())?;
        let [control, packets] = plan::pipe_names(&self.id);
        self.pipes = Some([
            Arc::new(Pipe::create(&control, false, &descriptor)?),
            Arc::new(Pipe::create(&packets, true, &descriptor)?),
        ]);
        Ok(())
    }

    fn start_service(&mut self) -> io::Result<u32> {
        let service = open_service(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?
            .ok_or(io::ErrorKind::NotFound)?;
        service.start(&[&self.id]).map_err(from_service)?;
        let deadline = Instant::now() + START_WAIT;
        loop {
            let status = service.query_status().map_err(from_service)?;
            if let Some(id) = status.process_id {
                self.process = Some(open_process(id)?);
                return Ok(id);
            }
            if status.current_state == ServiceState::Stopped {
                return Err(io::Error::other("it stopped at once"));
            }
            self.still_wanted(deadline)?;
            std::thread::sleep(LOOK_AGAIN);
        }
    }

    fn check_program(&mut self) -> io::Result<()> {
        let mut path = vec![0u16; 32_768];
        let mut length = path.len() as u32;
        // SAFETY: a live process, and a buffer of the length given.
        checked(unsafe {
            QueryFullProcessImageNameW(self.held()?, 0, path.as_mut_ptr(), &mut length)
        })?;
        let path = std::ffi::OsString::from_wide(&path[..length as usize]);
        if same_file(Path::new(&path), &self.program) {
            Ok(())
        } else {
            Err(io::Error::other("it is another program"))
        }
    }

    fn confine(&mut self) -> io::Result<()> {
        const LIMITS: u32 = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let process = self.held()?;
        // SAFETY: a job without name or attributes; the result is checked.
        let job = Handle::new(unsafe { CreateJobObjectW(ptr::null(), ptr::null()) })?;
        // SAFETY: all-zero limits are valid.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = LIMITS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        let size = mem::size_of_val(&limits) as u32;
        // SAFETY: live handles and a record of the size given.
        checked(unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast::<c_void>(),
                size,
            )
        })?;
        checked(unsafe { AssignProcessToJobObject(job.0, process) })?;
        // SAFETY: as above.
        let mut found: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { mem::zeroed() };
        checked(unsafe {
            QueryInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw mut found).cast::<c_void>(),
                size,
                ptr::null_mut(),
            )
        })?;
        let mut inside = 0;
        checked(unsafe { IsProcessInJob(process, job.0, &mut inside) })?;
        self.job = Some(job);
        let found = found.BasicLimitInformation;
        if inside == 0 || found.LimitFlags != LIMITS || found.ActiveProcessLimit != 1 {
            return Err(io::Error::other("its job is not as it was made"));
        }
        Ok(())
    }

    fn clients(&mut self) -> io::Result<[u32; 2]> {
        let deadline = Instant::now() + START_WAIT;
        let [control, packets] = self.pipes()?;
        for pipe in [control, packets] {
            let until = Until {
                halt: &self.halt,
                limit: Some(WAIT_SLICE),
            };
            while let Err(error) = pipe.connect(&self.done, &until) {
                if error.kind() != io::ErrorKind::TimedOut {
                    return Err(error);
                }
                if wait_any(&[self.held()?], Some(Duration::ZERO))?.is_some() {
                    return Err(io::Error::other("it ended at once"));
                }
                self.still_wanted(deadline)?;
            }
        }
        Ok([control.client()?, packets.client()?])
    }

    fn service_process(&mut self) -> io::Result<u32> {
        open_service(ServiceAccess::QUERY_STATUS)?
            .ok_or(io::ErrorKind::NotFound)?
            .query_status()
            .map_err(from_service)?
            .process_id
            .ok_or_else(|| io::Error::other("it stopped"))
    }

    fn send(&mut self, message: &[u8]) -> io::Result<()> {
        let [control, _] = self.pipes()?;
        let until = Until {
            halt: &self.halt,
            limit: Some(plan::LOGOUT),
        };
        control.write(message, &self.done, &until)
    }

    fn wait_exit(&mut self, limit: Duration) {
        if let Ok(process) = self.held() {
            let _ = wait_any(&[process], Some(limit));
        }
    }

    fn close(&mut self) {
        self.job = None;
        self.halt.set();
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
        self.pipes = None;
        self.process = None;
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.close();
    }
}

/// The two threads that carry packets between the adapter and the helper.
struct Relay {
    halt: Arc<Event>,
    threads: Vec<JoinHandle<()>>,
    /// Bytes from and to the helper.
    received: Arc<AtomicU64>,
    sent: Arc<AtomicU64>,
    ended: Arc<Mutex<Option<Instant>>>,
}

impl Relay {
    fn start(session: &Arc<wintun::Session>, packets: &Arc<Pipe>, link: &Link) -> io::Result<Self> {
        let mut relay = Self {
            halt: Arc::new(Event::new()?),
            threads: Vec::new(),
            received: Arc::default(),
            sent: Arc::default(),
            ended: Arc::default(),
        };
        type Carry =
            fn(&wintun::Session, &Pipe, &Link, &Event, &Event, &AtomicU64) -> io::Result<()>;
        let ways: [(&str, Carry, &Arc<AtomicU64>); 2] = [
            ("openconnect-out", carry_out, &relay.sent),
            ("openconnect-in", carry_in, &relay.received),
        ];
        for (name, carry, count) in ways {
            let (session, packets, link) = (session.clone(), packets.clone(), link.clone());
            let (halt, ended, count) = (relay.halt.clone(), relay.ended.clone(), count.clone());
            let done = Event::new()?;
            let thread = std::thread::Builder::new()
                .name(name.into())
                .spawn(move || {
                    let result = carry(&session, &packets, &link, &halt, &done, &count);
                    if let Err(error) = result
                        && !halt.is_set()
                    {
                        crate::log_warn!("engine", "Packets are no longer carried: {error}");
                    }
                    ended
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get_or_insert_with(Instant::now);
                    // Neither way goes on without the other.
                    halt.set();
                })?;
            relay.threads.push(thread);
        }
        Ok(relay)
    }

    fn ended(&self) -> Option<Instant> {
        *self.ended.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.halt.set();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// From the adapter to the helper.
fn carry_out(
    session: &wintun::Session,
    packets: &Pipe,
    link: &Link,
    halt: &Event,
    done: &Event,
    count: &AtomicU64,
) -> io::Result<()> {
    let until = Until { halt, limit: None };
    while !halt.is_set() {
        match session.receive()? {
            Some(packet) if link.sends(&packet) => {
                packets.write(&packet, done, &until)?;
                count.fetch_add(packet.len() as u64, Ordering::Relaxed);
            }
            Some(_) => {}
            None => {
                wait_any(&[session.readable(), halt.0.0], None)?;
            }
        }
    }
    Ok(())
}

/// From the helper to the adapter.
fn carry_in(
    session: &wintun::Session,
    packets: &Pipe,
    link: &Link,
    halt: &Event,
    done: &Event,
    count: &AtomicU64,
) -> io::Result<()> {
    let until = Until { halt, limit: None };
    let mut buffer = vec![0; LONGEST_PACKET];
    while !halt.is_set() {
        let length = packets.read(&mut buffer, done, &until)?;
        let packet = &buffer[..length];
        if link.takes(packet) && session.send(packet)? {
            count.fetch_add(length as u64, Ordering::Relaxed);
        }
    }
    Ok(())
}

/// The adapter and what moves its packets. Field order is drop order: the threads end
/// before the session, and that before the adapter.
struct Tunnel {
    relay: Option<Relay>,
    session: Arc<wintun::Session>,
    /// Kept only to be closed last.
    _adapter: wintun::Adapter,
    link: Link,
}

/// What [`super::remote`] puts routes, DNS and the guard's permit on.
pub struct Assigned {
    pub luid: NET_LUID_LH,
    pub index: u32,
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub domains: Vec<String>,
}

/// One attempt: its helper, and the adapter once the server assigned one.
pub struct Connection {
    tunnel: Option<Tunnel>,
    /// Taken only while it is being ended.
    helper: Option<Process>,
    told: Arc<Mutex<Told>>,
    /// The physical interface the helper's sockets are bound to.
    bound: (u32, NET_LUID_LH),
}

impl Connection {
    /// Starts the helper for `config` towards `server`.
    pub async fn start(
        config: &Request,
        server: IpAddr,
        cancel: watch::Receiver<bool>,
    ) -> Result<Self, FailureCode> {
        let bound = net::best_interface(
            server,
            &[super::openvpn::ADAPTER_GUID, super::tunnel::ADAPTER_GUID],
        )
        .map_err(|_| FailureCode::Transport)?;
        let interface = NonZeroU32::new(bound.0).ok_or(FailureCode::Transport)?;
        let message = plan::start_message(config, server, interface).map_err(|reason| {
            crate::log_error!("engine", "{reason}");
            FailureCode::UnsupportedConfiguration
        })?;
        let told = Arc::new(Mutex::new(Told::default()));
        let browser = config.sign_in.is_some();
        let heard = told.clone();
        // Windows takes its time to start a service; Status is answered
        // meanwhile.
        let helper = tokio::task::spawn_blocking(move || {
            let failed = |error| NotStarted::Step("preparing it", error);
            let mut helper = Process::new(cancel).map_err(failed)?;
            plan::start(&mut helper, &message)?;
            let pipe = helper.pipes().map_err(failed)?[0].clone();
            let halt = helper.halt.clone();
            let listener = std::thread::Builder::new()
                .name("openconnect".into())
                .spawn(move || listen(&pipe, &halt, &heard, browser));
            // Dropping the helper on an error kills it.
            helper.listener = Some(listener.map_err(failed)?);
            Ok::<_, NotStarted>(helper)
        })
        .await
        .map_err(|_| FailureCode::EngineFailed)?
        .map_err(|error| {
            crate::log_error!("engine", "{error}");
            error.failure()
        })?;
        Ok(Self {
            tunnel: None,
            helper: Some(helper),
            told,
            bound,
        })
    }

    /// Whether the server assigned a tunnel. An error is what the session
    /// ends with, as the helper gave it.
    pub fn progress(&self) -> Result<bool, FailureCode> {
        let told = lock(&self.told);
        let carried = told.tunnel.is_some();
        if let Some(code) = told.failed {
            return Err(plan::settled(code, told.reached, carried));
        }
        let relay = self
            .tunnel
            .as_ref()
            .and_then(|tunnel| tunnel.relay.as_ref());
        if relay
            .and_then(Relay::ended)
            .is_some_and(|ended| ended.elapsed() >= LAST_WORD)
        {
            return Err(FailureCode::Transport);
        }
        Ok(carried)
    }

    /// The physical network is the one the helper's sockets are bound to.
    pub fn network_kept(&self) -> bool {
        net::interface_up(self.bound.0, self.bound.1)
    }

    /// What `code` means for an attempt that got this far.
    pub fn settled(&self, code: FailureCode) -> FailureCode {
        let told = lock(&self.told);
        plan::settled(code, told.reached, told.tunnel.is_some())
    }

    pub fn page(&self) -> Option<Result<SignInPage, PageRefusal>> {
        lock(&self.told).page.clone()
    }

    /// Makes the adapter with what the server assigned. Nothing is carried
    /// yet.
    pub fn open_adapter(
        &mut self,
        config: &Request,
        library: Arc<wintun::Library>,
    ) -> Result<Assigned, FailureCode> {
        let report = lock(&self.told)
            .tunnel
            .clone()
            .ok_or(FailureCode::EngineFailed)?;
        describe(&report);
        let link = Link::new(config, &report);
        if link.addresses.is_empty() {
            crate::log_error!("engine", "The server assigned no usable address.");
            return Err(FailureCode::PolicyVerificationFailed);
        }
        let failed = |error: io::Error| {
            crate::log_error!("engine", "Configuring the tunnel adapter failed: {error}");
            FailureCode::PolicyVerificationFailed
        };
        // OpenVPN's identity: only one of them has a session at a time, and
        // whoever leaves out MasterVPN's own adapters knows it.
        let adapter = wintun::Adapter::create(library, ADAPTER_NAME, &super::openvpn::ADAPTER_GUID)
            .map_err(|error| {
                crate::log_error!("engine", "The tunnel adapter could not be created: {error}");
                FailureCode::EngineFailed
            })?;
        let luid = adapter.luid();
        for address in &link.addresses {
            net::add_address(luid, (*address).into()).map_err(failed)?;
        }
        for (ipv4, family) in [(true, AF_INET), (false, AF_INET6)] {
            if link
                .addresses
                .iter()
                .any(|address| address.is_ipv4() == ipv4)
            {
                net::set_mtu(luid, family, u32::from(link.mtu)).map_err(failed)?;
                net::set_interface_metric(luid, family, 0).map_err(failed)?;
            }
        }
        let index = net::index_of(luid).map_err(failed)?;
        let session = adapter.start_session().map_err(|error| {
            crate::log_error!("engine", "The tunnel session could not start: {error}");
            FailureCode::EngineFailed
        })?;
        let addresses = link.addresses.clone();
        self.tunnel = Some(Tunnel {
            relay: None,
            session: Arc::new(session),
            _adapter: adapter,
            link,
        });
        Ok(Assigned {
            luid,
            index,
            addresses,
            dns: report.dns,
            domains: report.domains,
        })
    }

    /// Carries packets. Called once the guard permits the adapter.
    pub fn carry(&mut self) -> Result<(), FailureCode> {
        let tunnel = self.tunnel.as_mut().ok_or(FailureCode::EngineFailed)?;
        let helper = self.helper.as_ref().ok_or(FailureCode::EngineFailed)?;
        let relay = helper
            .pipes()
            .and_then(|[_, packets]| Relay::start(&tunnel.session, packets, &tunnel.link))
            .map_err(|error| {
                crate::log_error!("engine", "The packet relay could not start: {error}");
                FailureCode::EngineFailed
            })?;
        tunnel.relay = Some(relay);
        Ok(())
    }

    /// Bytes received and sent through the tunnel.
    pub fn traffic(&self) -> (u64, u64) {
        self.tunnel
            .as_ref()
            .and_then(|tunnel| tunnel.relay.as_ref())
            .map_or((0, 0), |relay| {
                (
                    relay.received.load(Ordering::Relaxed),
                    relay.sent.load(Ordering::Relaxed),
                )
            })
    }

    /// Ends the helper and removes the adapter. After an error it can be
    /// called again.
    pub async fn close(&mut self) -> io::Result<()> {
        if let Some(tunnel) = &mut self.tunnel {
            tunnel.relay = None;
        }
        if let Some(mut helper) = self.helper.take() {
            // The log-out takes up to three seconds.
            let (helper, ended) = tokio::task::spawn_blocking(move || {
                let ended = plan::end(&mut helper);
                (helper, ended)
            })
            .await
            .map_err(io::Error::other)?;
            if ended.is_err() {
                self.helper = Some(helper);
            }
            ended?;
        }
        self.tunnel = None;
        Ok(())
    }
}

/// Logs what the server asked for that the user's own choices replace.
fn describe(tunnel: &TunnelReport) {
    let [included, excluded] = [tunnel.included, tunnel.excluded].map(|[v4, v6]| v4 + v6);
    if included + excluded > 0 {
        crate::log_info!(
            "engine",
            "The server routes {included} networks and leaves out {excluded}; the connection's own choice applies."
        );
    }
    if tunnel.proxy_script {
        crate::log_warn!(
            "engine",
            "The server's proxy script was ignored: MasterVPN does not change this computer's proxy."
        );
    }
    if tunnel.banner > 0 {
        crate::log_info!(
            "engine",
            "The server sent a banner of {} bytes, which is not shown.",
            tunnel.banner
        );
    }
}

/// A browser sign-in of one attempt: the page the helper reported and the
/// window that lets its sites out, as for OpenVPN's web sign-in. The browser
/// then returns to the helper on loopback, which the guard always permits.
#[derive(Default)]
pub struct Browser {
    /// Since when the server waits for the user.
    held: Option<Instant>,
    checked: Option<Instant>,
    /// Never beside a tunnel.
    window: Option<Window>,
}

impl Browser {
    fn standing(&self, config: &Request) -> Standing {
        let held = self.held.map(|since| since.elapsed());
        Standing::of(config.sign_in.as_deref(), held)
    }

    /// One look at an attempt whose page waits for the user. `guarded` is
    /// whether the ordinary guard is whole.
    pub async fn wait(
        &mut self,
        config: &Request,
        page: Result<SignInPage, PageRefusal>,
        guarded: impl Fn() -> bool,
    ) -> Result<(), FailureCode> {
        self.held.get_or_insert_with(Instant::now);
        self.check(config).await?;
        let request = match page {
            Ok(page) => SignInRequest::Page {
                page,
                timeout: None,
            },
            Err(reason) => {
                crate::log_warn!("engine", "The server's sign-in page was refused: {reason}.");
                SignInRequest::Refused(reason)
            }
        };
        match step(self.standing(config), Turn::Held(&request)) {
            Step::End(code) => return Err(code),
            Step::Show => {
                if let (Some(sign_in), SignInRequest::Page { page, timeout }) =
                    (&config.sign_in, request)
                {
                    sign_in.begin(page, timeout).ok_or(FailureCode::Transport)?;
                }
            }
            _ => {}
        }
        self.open(config, guarded).await
    }

    /// Another VPN that takes every name ends a sign-in as it refuses Connect,
    /// and an open window is as it was made.
    async fn check(&mut self, config: &Request) -> Result<(), FailureCode> {
        if self
            .checked
            .is_some_and(|checked| checked.elapsed() < HELD_CHECK)
        {
            return Ok(());
        }
        super::other_vpns::pin_found(&config.other_vpns)?;
        if let Some(window) = &mut self.window {
            match window.check().await {
                Ok(Health::Intact) => {}
                // Its thread ends it at the sign-in's deadline.
                Ok(Health::Over) => return Err(FailureCode::SignInTimedOut),
                Ok(Health::Changed) => {
                    crate::log_error!("dns", "Something else changed the sign-in window.");
                    return Err(FailureCode::PolicyVerificationFailed);
                }
                Err(error) => {
                    crate::log_error!("dns", "The sign-in window could not be read: {error}");
                    return Err(FailureCode::PolicyVerificationFailed);
                }
            }
        }
        self.checked = Some(Instant::now());
        Ok(())
    }

    /// Opens the window once the user asks for the page, and hands it out.
    async fn open(
        &mut self,
        config: &Request,
        guarded: impl Fn() -> bool,
    ) -> Result<(), FailureCode> {
        let Some(sign_in) = &config.sign_in else {
            return Ok(());
        };
        let Some(request) = sign_in.requested() else {
            return Ok(());
        };
        match step(self.standing(config), Turn::Asked) {
            Step::Open => {
                if !guarded() {
                    return Err(FailureCode::ProtectionLost);
                }
                self.window
                    .insert(Window::new(Computer::new(config.other_vpns.clone())))
                    .open(request.sites, request.ends, boot_time)
                    .await
                    // Time that ran out meanwhile is no fault of the window.
                    .map_err(|code| {
                        if sign_in.expired() {
                            FailureCode::SignInTimedOut
                        } else {
                            code
                        }
                    })?;
                if !guarded() {
                    return Err(FailureCode::ProtectionLost);
                }
            }
            Step::Answer => {}
            Step::End(code) => return Err(code),
            _ => return Ok(()),
        }
        sign_in.opened(request.reply);
        Ok(())
    }

    /// The server goes on to the tunnel: the sign-in and its window end first.
    pub async fn leave(
        &mut self,
        config: &Request,
        guarded: impl Fn() -> bool,
    ) -> Result<(), FailureCode> {
        match step(self.standing(config), Turn::Released) {
            Step::Close => self.close(config, guarded).await,
            Step::End(code) => Err(code),
            _ => Ok(()),
        }
    }

    /// The guard is the ordinary one, verified, once this returns.
    async fn close(
        &mut self,
        config: &Request,
        guarded: impl Fn() -> bool,
    ) -> Result<(), FailureCode> {
        if let Some(sign_in) = &config.sign_in {
            sign_in.end();
        }
        if self.window.is_none() {
            return Ok(());
        }
        self.close_window().await.map_err(|error| {
            crate::log_error!("dns", "The sign-in window could not be closed: {error}");
            FailureCode::PolicyVerificationFailed
        })?;
        if guarded() {
            Ok(())
        } else {
            Err(FailureCode::ProtectionLost)
        }
    }

    /// Kept after an error, so that cleanup tries again.
    pub async fn close_window(&mut self) -> io::Result<()> {
        if let Some(window) = &mut self.window {
            window.close().await?;
            self.window = None;
        }
        Ok(())
    }

    /// However the attempt ended, its sign-in ends too.
    pub async fn end<T>(
        &mut self,
        config: &Request,
        result: Result<T, FailureCode>,
        guarded: impl Fn() -> bool,
    ) -> Result<T, FailureCode> {
        let result = result.map_err(
            |code| match step(self.standing(config), Turn::Ended(code)) {
                Step::End(code) => code,
                _ => code,
            },
        );
        self.held = None;
        self.checked = None;
        self.close(config, guarded).await?;
        result
    }
}
