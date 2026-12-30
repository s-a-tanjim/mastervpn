//! The log's second destination on Windows: the Application event log, under
//! the source the installer registers (`packaging/windows`).
//!
//! `EventCreate.exe`, part of Windows, is the source's message file: each of
//! its messages is a lone `%1`, so a record's text is only ever an insertion
//! string and never a format ([`crate::event_log`]).
//!
//! A thread of its own does the writing, so an Event Log service that is slow
//! or stopped never delays the controller; records it cannot take are only in
//! the log file.
use crate::event_log::{event_id, event_text, is_reported};
use mastervpn_core::logs::LogLevel;
use std::{
    io, ptr,
    sync::{Mutex, PoisonError, mpsc},
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::{HANDLE, NO_ERROR},
        System::{
            EventLog::{
                DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
                EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
            },
            Registry::{HKEY_LOCAL_MACHINE, RRF_RT_ANY, RegGetValueW},
        },
    },
    w,
};

/// Records waiting for the writing thread.
const QUEUE: usize = 256;
/// How long a stopping service waits for the queue to empty.
const FINISH_WAIT: Duration = Duration::from_secs(2);

struct Record {
    level: LogLevel,
    source: &'static str,
    text: String,
}

struct Writer {
    records: mpsc::SyncSender<Record>,
    /// Disconnected once the writing thread has ended.
    ended: mpsc::Receiver<()>,
}

static WRITER: Mutex<Option<Writer>> = Mutex::new(None);

/// Sends later records to the Event Log too. Does nothing when the source is
/// not registered, as in a run without the installer: Windows would file the
/// events under a source it cannot describe.
pub(super) fn start() {
    if !registered() {
        return;
    }
    let (records, queue) = mpsc::sync_channel::<Record>(QUEUE);
    // Carries nothing: its end tells that the thread is gone.
    let (running, ended) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("event-log".into())
        .spawn(move || {
            let _running: mpsc::Sender<()> = running;
            let mut source = None;
            for record in queue {
                write(&mut source, &record);
            }
        });
    if thread.is_ok() {
        *WRITER.lock().unwrap_or_else(PoisonError::into_inner) = Some(Writer { records, ended });
    }
}

/// Called by [`crate::logging`] for every record it writes.
pub(crate) fn report(level: LogLevel, source: &'static str, message: &str) {
    if !is_reported(level) {
        return;
    }
    if let Ok(writer) = WRITER.lock()
        && let Some(writer) = writer.as_ref()
    {
        // A full queue drops the record rather than wait.
        let _ = writer.records.try_send(Record {
            level,
            source,
            text: event_text(source, message),
        });
    }
}

/// Writes what is queued, before the service reports that it has stopped.
pub(crate) fn finish() {
    let writer = WRITER.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(Writer { records, ended }) = writer {
        drop(records);
        let _ = ended.recv_timeout(FINISH_WAIT);
    }
}

fn registered() -> bool {
    // SAFETY: NUL-terminated names; no type, data or size is asked for, so
    // the call only tells whether the string value exists.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Services\EventLog\Application\MasterVPN"),
            w!("EventMessageFile"),
            RRF_RT_ANY,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    code == NO_ERROR
}

/// An open handle to the source.
struct Source(HANDLE);

impl Source {
    fn open() -> io::Result<Self> {
        // SAFETY: the local computer and a NUL-terminated source name.
        let handle = unsafe { RegisterEventSourceW(ptr::null(), w!("MasterVPN")) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegisterEventSourceW and is closed once.
        unsafe { DeregisterEventSource(self.0) };
    }
}

/// Opens the source on first use and again after a failure, such as a
/// restarted Event Log service.
fn write(source: &mut Option<Source>, record: &Record) {
    if source.is_none() {
        *source = Source::open().ok();
    }
    let Some(open) = source else { return };
    let text: Vec<u16> = record.text.encode_utf16().chain(Some(0)).collect();
    let strings = [text.as_ptr()];
    let kind = match record.level {
        LogLevel::Error => EVENTLOG_ERROR_TYPE,
        LogLevel::Warn => EVENTLOG_WARNING_TYPE,
        LogLevel::Info | LogLevel::Debug => EVENTLOG_INFORMATION_TYPE,
    };
    // SAFETY: a live handle and one NUL-terminated string that outlives the
    // call; no user SID and no raw data.
    let written = unsafe {
        ReportEventW(
            open.0,
            kind,
            0,
            event_id(record.source),
            ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            ptr::null(),
        )
    };
    if written == 0 {
        *source = None;
    }
}
