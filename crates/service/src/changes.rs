//! Wake-up channels shared by the platforms' change monitors.
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
#[cfg(desktop)]
use std::time::Duration;
use tokio::{sync::watch, task::JoinHandle};

#[cfg(target_os = "macos")]
use crate::macos::changes::Monitor;
#[cfg(target_os = "linux")]
use crate::network_changes::Monitor;
#[cfg(windows)]
use crate::windows::changes::Monitor;

/// Between two wake-ups of one source: at most 4 a second.
#[cfg(desktop)]
pub(crate) const NOTICE_PAUSE: Duration = Duration::from_millis(250);

/// Passes notices on at that rate, the first at once and none lost: those that
/// come during a pause are one notice after it. Ends with `source`.
#[cfg(any(windows, all(test, desktop)))]
pub(crate) async fn pace(mut source: watch::Receiver<()>, paced: watch::Sender<()>) {
    while source.changed().await.is_ok() {
        paced.send_replace(());
        tokio::time::sleep(NOTICE_PAUSE).await;
    }
}

/// Closing a source wakes once; it must not create a busy loop or stop polling.
pub(crate) async fn changed(changes: &mut Option<watch::Receiver<()>>) {
    if let Some(receiver) = changes {
        if receiver.changed().await.is_err() || receiver.has_changed().is_err() {
            *changes = None;
        }
    } else {
        std::future::pending::<()>().await;
    }
}

/// How often this computer's network changed since the controller started.
/// Status reports it, so the desktop knows when to read the network again.
pub(crate) struct NetworkCounter {
    count: Arc<AtomicU32>,
    worker: JoinHandle<()>,
}

impl NetworkCounter {
    /// Counts for as long as it is held; stays at 0 if this host's changes
    /// cannot be watched.
    #[cfg(desktop)]
    pub(crate) fn start() -> Self {
        let count = Arc::new(AtomicU32::new(0));
        let counter = count.clone();
        let worker = tokio::spawn(async move {
            // Held here: dropping the monitor ends its notices.
            if let Ok(monitor) = Monitor::start() {
                tally(monitor.changes(), &counter).await;
            }
        });
        Self { count, worker }
    }

    /// Counts the notices of `changes`, for as long as it is held.
    #[cfg(mobile)]
    pub(crate) fn of(changes: watch::Receiver<()>) -> Self {
        let count = Arc::new(AtomicU32::new(0));
        let counter = count.clone();
        let worker = tokio::spawn(async move { tally(changes, &counter).await });
        Self { count, worker }
    }

    pub(crate) fn value(&self) -> u32 {
        self.count.load(Ordering::Relaxed)
    }
}

impl Drop for NetworkCounter {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

async fn tally(mut changes: watch::Receiver<()>, count: &AtomicU32) {
    while changes.changed().await.is_ok() {
        count.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(desktop)]
    #[tokio::test(start_paused = true)]
    async fn a_flood_wakes_at_once_and_then_four_times_a_second() {
        let (flood, source) = watch::channel(());
        let (sender, mut paced) = watch::channel(());
        let task = tokio::spawn(pace(source, sender));
        let start = tokio::time::Instant::now();
        flood.send_replace(());
        paced.changed().await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
        let mut wakes = 1;
        while start.elapsed() < Duration::from_secs(10) {
            flood.send_replace(());
            tokio::time::sleep(Duration::from_millis(1)).await;
            if paced.has_changed().unwrap() {
                paced.borrow_and_update();
                wakes += 1;
            }
        }
        assert!((38..=41).contains(&wakes), "{wakes}");
        // The last notice comes through although it came during a pause.
        tokio::time::sleep(NOTICE_PAUSE).await;
        paced.borrow_and_update();
        flood.send_replace(());
        paced.changed().await.unwrap();
        flood.send_replace(());
        paced.changed().await.unwrap();
        drop(flood);
        task.await.unwrap();
        assert!(paced.changed().await.is_err());
    }

    #[tokio::test]
    async fn each_notice_moves_the_counter_until_the_source_closes() {
        let (sender, receiver) = watch::channel(());
        let count = Arc::new(AtomicU32::new(0));
        let counter = count.clone();
        let task = tokio::spawn(async move { tally(receiver, &counter).await });
        for expected in 1..=3 {
            sender.send_replace(());
            while count.load(Ordering::Relaxed) < expected {
                tokio::task::yield_now().await;
            }
        }
        drop(sender);
        task.await.unwrap();
        assert_eq!(count.load(Ordering::Relaxed), 3);
    }
}
