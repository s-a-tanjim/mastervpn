//! The controller's log. Every record goes into a bounded buffer that
//! authorized users read over IPC (`Command::Logs`), and either to stderr,
//! which systemd sends to the journal with the record's priority, or, once
//! [`log_to_file`] has opened one, to a rotated log file instead. The Windows
//! service also copies them to the Event Log (`windows::event_log`).
//!
//! A thread of its own writes them, so a disk or journal that is full, closed
//! or slow never delays or ends the controller. It loses the record there; the
//! buffer has it.
//!
//! Never log secrets: keys, passwords, challenge responses, profile text or
//! the OpenVPN engine's display text.
#[cfg(any(windows, target_os = "macos"))]
use mastervpn_core::connection::model::FailureCode;
use mastervpn_core::logs::{LogBatch, LogBuffer, LogLevel, Pushed};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// The service log is rotated to `<name>.1` (replacing an older one) once it
/// reaches this size, so two files hold at most about twice this much.
const FILE_LIMIT: u64 = 4 * 1024 * 1024;
/// Records waiting for the writing thread.
const QUEUE: usize = 1024;
/// How long a program that ends waits for its last message to be written.
const LAST_MESSAGE: Duration = Duration::from_secs(2);

/// A plain append-only log file, for platforms whose service has no journal
/// (Windows, macOS). Created by [`log_to_file`].
struct FileSink {
    path: PathBuf,
    file: File,
    written: u64,
}

impl FileSink {
    fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let written = file.metadata()?.len();
        let mut sink = Self {
            path: path.to_owned(),
            file,
            written,
        };
        if sink.written >= FILE_LIMIT {
            sink.rotate()?;
        }
        Ok(sink)
    }

    fn rotate(&mut self) -> io::Result<()> {
        let mut older = self.path.clone().into_os_string();
        older.push(".1");
        // Replaces an existing `.1` on every platform std supports.
        fs::rename(&self.path, older)?;
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.written = 0;
        Ok(())
    }

    fn write_line(&mut self, line: &str) {
        if self.written >= FILE_LIMIT && self.rotate().is_err() {
            return;
        }
        // A full disk must never stop the controller.
        if writeln!(self.file, "{line}").is_ok() {
            self.written += line.len() as u64 + 1;
        }
    }
}

fn file_sink() -> &'static Mutex<Option<FileSink>> {
    static SINK: OnceLock<Mutex<Option<FileSink>>> = OnceLock::new();
    SINK.get_or_init(Default::default)
}

/// Appends every later record to `path`, one line each with a UTC timestamp,
/// in place of stderr. The caller owns the file's permissions (see
/// `windows::store` and `macos::store`).
pub fn log_to_file(path: &Path) -> io::Result<()> {
    let sink = FileSink::open(path)?;
    if let Ok(mut slot) = file_sink().lock() {
        *slot = Some(sink);
    }
    Ok(())
}

/// `YYYY-MM-DD HH:MM:SS.mmm` in UTC, the journal's own clock-free form.
pub fn utc_time(unix_millis: u64) -> String {
    let (days, millis) = (unix_millis / 86_400_000, unix_millis % 86_400_000);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{:03}",
        millis / 3_600_000,
        millis / 60_000 % 60,
        millis / 1000 % 60,
        millis % 1000
    )
}

fn buffer() -> &'static Mutex<LogBuffer> {
    static BUFFER: OnceLock<Mutex<LogBuffer>> = OnceLock::new();
    BUFFER.get_or_init(Default::default)
}

/// Under systemd, stderr is a journal stream and a `<N>` prefix sets each
/// line's priority; elsewhere lines carry a readable level instead.
fn journal() -> bool {
    static JOURNAL: OnceLock<bool> = OnceLock::new();
    *JOURNAL.get_or_init(|| std::env::var_os("JOURNAL_STREAM").is_some())
}

/// One record on its way to the file or stderr.
struct Line {
    unix_millis: u64,
    level: LogLevel,
    source: &'static str,
    message: String,
}

impl Line {
    fn for_file(&self) -> String {
        format!(
            "{} {:<5} {}: {}",
            utc_time(self.unix_millis),
            self.level.label(),
            self.source,
            self.message
        )
    }

    fn for_stderr(&self) -> String {
        let Self {
            source, message, ..
        } = self;
        if journal() {
            format!("<{}>{source}: {message}\n", self.level.syslog_priority())
        } else {
            format!("{} {source}: {message}\n", self.level.label())
        }
    }
}

/// The thread that writes records, and the queue it takes them from.
struct Writer {
    lines: mpsc::SyncSender<Line>,
    queued: AtomicU64,
    written: Arc<AtomicU64>,
}

impl Writer {
    fn start(mut write: impl FnMut(Line) + Send + 'static) -> io::Result<Self> {
        let (lines, queue) = mpsc::sync_channel(QUEUE);
        let written = Arc::new(AtomicU64::new(0));
        let count = written.clone();
        std::thread::Builder::new()
            .name("log".into())
            .spawn(move || {
                for line in queue {
                    write(line);
                    count.fetch_add(1, Ordering::Release);
                }
            })?;
        Ok(Self {
            lines,
            queued: AtomicU64::new(0),
            written,
        })
    }

    /// A full queue drops the record rather than wait.
    fn offer(&self, line: Line) {
        if self.lines.try_send(line).is_ok() {
            self.queued.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Waits until what this thread has offered is written, but no longer than
    /// `limit`.
    fn finish(&self, limit: Duration) {
        let queued = self.queued.load(Ordering::Relaxed);
        let start = Instant::now();
        while self.written.load(Ordering::Acquire) < queued && start.elapsed() < limit {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Started with the first record. `None` when its thread could not start:
/// records are then only in the buffer.
static WRITER: OnceLock<Option<Writer>> = OnceLock::new();

fn writer() -> Option<&'static Writer> {
    WRITER.get_or_init(|| Writer::start(write).ok()).as_ref()
}

fn write(line: Line) {
    if let Ok(mut slot) = file_sink().lock()
        && let Some(sink) = slot.as_mut()
    {
        sink.write_line(&line.for_file());
    } else {
        // In one piece, so that lines of other programs do not end up in it.
        let _ = io::stderr().write_all(line.for_stderr().as_bytes());
    }
}

/// Waits until the records so far are written, but no longer than `limit`.
/// Called before the process ends.
pub fn finish(limit: Duration) {
    if let Some(Some(writer)) = WRITER.get() {
        writer.finish(limit);
    }
}

/// For `main`: prints why the program ends, after the records so far. A stderr
/// that nobody reads does not keep it from ending.
pub fn print_error(message: &str) {
    finish(LAST_MESSAGE);
    let text = format!("{message}\n");
    let (done, printed) = mpsc::channel();
    let printing = std::thread::Builder::new().spawn(move || {
        let _ = io::stderr().write_all(text.as_bytes());
        let _ = done.send(());
    });
    if printing.is_ok() {
        let _ = printed.recv_timeout(LAST_MESSAGE);
    }
}

/// Sends panics to the log: a service has no console, and the default hook
/// would wait for the journal.
#[cfg(desktop)]
pub(crate) fn log_panics() {
    std::panic::set_hook(Box::new(|info| {
        crate::log_error!("service", "Panic: {info}");
    }));
}

/// Records one message. Use the `log_*!` macros rather than calling this.
pub fn record(level: LogLevel, source: &'static str, message: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let written = match buffer().lock() {
        Ok(mut buffer) => buffer.push(level, source, message, now),
        Err(_) => return,
    };
    for pushed in written {
        if let Pushed::Written {
            level,
            source,
            message,
        } = pushed
        {
            #[cfg(windows)]
            crate::windows::event_log::report(level, source, &message);
            let line = Line {
                unix_millis: now.as_millis() as u64,
                level,
                source,
                message,
            };
            if cfg!(test) {
                // Only a test's own thread has its output captured.
                eprint!("{}", line.for_stderr());
            } else if let Some(writer) = writer() {
                writer.offer(line);
            }
        }
    }
}

/// Records after `after`; see [`LogBuffer::read`].
pub fn read(after: Option<u64>) -> LogBatch {
    buffer()
        .lock()
        .map(|buffer| buffer.read(after))
        .unwrap_or_else(|_| LogBuffer::default().read(None))
}

/// `log_error!("source", "format", args…)`; likewise `log_warn!`,
/// `log_info!` and `log_debug!`.
#[macro_export]
macro_rules! log_error {
    ($source:literal, $($message:tt)+) => {
        $crate::logging::record(
            mastervpn_core::logs::LogLevel::Error, $source, &format!($($message)+))
    };
}

#[macro_export]
macro_rules! log_warn {
    ($source:literal, $($message:tt)+) => {
        $crate::logging::record(
            mastervpn_core::logs::LogLevel::Warn, $source, &format!($($message)+))
    };
}

#[macro_export]
macro_rules! log_info {
    ($source:literal, $($message:tt)+) => {
        $crate::logging::record(
            mastervpn_core::logs::LogLevel::Info, $source, &format!($($message)+))
    };
}

#[macro_export]
macro_rules! log_debug {
    ($source:literal, $($message:tt)+) => {
        $crate::logging::record(
            mastervpn_core::logs::LogLevel::Debug, $source, &format!($($message)+))
    };
}

/// Every record kept, which can be more than one `read` returns; for the tests
/// of the Linux engines.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn everything() -> Vec<mastervpn_core::logs::LogRecord> {
    let mut records = Vec::new();
    let mut after = None;
    loop {
        let batch = read(after);
        after = batch.next.parse().ok();
        records.extend(batch.records);
        if !batch.more {
            return records;
        }
    }
}

/// For `map_err`: logs which step of a connection failed and the system's or a
/// library's own `error`, which the `code` to report does not carry.
#[cfg(any(windows, target_os = "macos"))]
pub(crate) fn step_failed<E: std::fmt::Display>(
    step: &'static str,
    code: FailureCode,
) -> impl Fn(E) -> FailureCode {
    move |error| {
        crate::log_error!("engine", "{step} failed: {error}");
        code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_times() {
        assert_eq!(utc_time(0), "1970-01-01 00:00:00.000");
        assert_eq!(utc_time(951_782_400_123), "2000-02-29 00:00:00.123");
        assert_eq!(utc_time(1_796_342_399_999), "2026-12-03 23:59:59.999");
    }

    #[test]
    fn the_file_sink_appends_and_rotates_at_the_limit() {
        let directory = std::env::temp_dir().join(format!("mvpn-log-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("service.log");
        let mut sink = FileSink::open(&path).unwrap();
        sink.write_line("first");
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\n");
        sink.written = FILE_LIMIT;
        sink.write_line("second");
        assert_eq!(fs::read_to_string(&path).unwrap(), "second\n");
        assert_eq!(
            fs::read_to_string(directory.join("service.log.1")).unwrap(),
            "first\n"
        );
        // Reopening an oversized file rotates it before the first write.
        fs::write(&path, vec![b'x'; FILE_LIMIT as usize]).unwrap();
        let reopened = FileSink::open(&path).unwrap();
        assert_eq!(reopened.written, 0);
        fs::remove_dir_all(directory).unwrap();
    }

    fn line(message: &str) -> Line {
        Line {
            unix_millis: 0,
            level: LogLevel::Warn,
            source: "test",
            message: message.into(),
        }
    }

    #[test]
    fn what_is_written_names_the_level_and_source() {
        let line = line("text");
        assert_eq!(line.for_file(), "1970-01-01 00:00:00.000 WARN  test: text");
        assert!(line.for_stderr().ends_with("test: text\n"));
    }

    #[test]
    fn records_are_written_in_order_and_awaited_at_the_end() {
        let (sink, received) = mpsc::channel();
        let writer = Writer::start(move |line| {
            std::thread::sleep(Duration::from_millis(1));
            sink.send(line.message).unwrap();
        })
        .unwrap();
        for number in 0..20 {
            writer.offer(line(&number.to_string()));
        }
        writer.finish(Duration::from_secs(60));
        let written: Vec<String> = received.try_iter().collect();
        let expected: Vec<String> = (0..20).map(|number| number.to_string()).collect();
        assert_eq!(written, expected);
    }

    #[test]
    fn a_sink_that_never_returns_loses_records_and_delays_nobody() {
        let (_held, wait) = mpsc::channel::<()>();
        let writer = Writer::start(move |_| {
            let _ = wait.recv();
        })
        .unwrap();
        let start = Instant::now();
        for _ in 0..10 * QUEUE {
            writer.offer(line("text"));
        }
        writer.finish(Duration::from_millis(50));
        assert!(start.elapsed() < Duration::from_secs(10));
        // One is being written, the others wait.
        assert!(writer.queued.load(Ordering::Relaxed) <= QUEUE as u64 + 1);
    }

    #[test]
    fn records_reach_the_shared_buffer_in_order() {
        let before: u64 = read(None).next.parse().unwrap();
        crate::log_warn!("test", "first {}", 1);
        crate::log_debug!("test", "second");
        let batch = read(Some(before));
        let ours: Vec<_> = batch
            .records
            .iter()
            .filter(|record| record.source == "test")
            .map(|record| (record.level, record.message.as_str()))
            .collect();
        assert_eq!(
            ours,
            [(LogLevel::Warn, "first 1"), (LogLevel::Debug, "second")]
        );
    }
}
