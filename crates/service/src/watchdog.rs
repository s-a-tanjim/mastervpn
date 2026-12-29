//! Limits what may hold the controller up. The thread that answers requests
//! also runs the executors, so a call that blocks it stops Status, Disconnect
//! and every timer on it: a thread of its own notices that. An executor's step
//! that waits without blocking is counted by the executor ([`StepLimit`]).
//!
//! Both count their own regular looks and never compare clocks. Those looks
//! stand still while the computer sleeps or a debugger holds the process, and
//! missed ones are not made up for, so neither uses up any of the time.
use crate::vital::end_process;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

/// Between two signs of life, and between two looks for one.
const LOOK: Duration = Duration::from_secs(5);
/// Looks without a sign of life: 3 minutes. The longest calls known are the
/// first start of a tunnel driver on Windows, which installs it.
const SILENT_LOOKS: u32 = 36;

/// Between two ticks of a [`StepLimit`].
pub(crate) const STEP_TICK: Duration = Duration::from_secs(1);
/// 10 minutes for one step. Those that wait have limits of their own well below
/// it: 10 s for lookups, 135 s for a server's answer.
const STEP_TICKS: u32 = 600;
/// 3 minutes for a step that was told to stop, as for a Disconnect.
const STOPPING_TICKS: u32 = 180;

/// Consecutive looks at which the thread gave no sign of life.
#[derive(Default)]
struct Silence {
    last: u64,
    looks: u32,
}

impl Silence {
    fn too_long(&mut self, signs: u64) -> bool {
        if signs == self.last {
            self.looks += 1;
        } else {
            *self = Self {
                last: signs,
                looks: 0,
            };
        }
        self.looks >= SILENT_LOOKS
    }
}

/// Watches the runtime this is called on until the process ends: a stop that
/// hangs is a fault as well.
pub(crate) fn start() -> std::io::Result<()> {
    let signs = Arc::new(AtomicU64::new(0));
    let seen = signs.clone();
    std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(move || {
            let mut silence = Silence::default();
            loop {
                std::thread::sleep(LOOK);
                if silence.too_long(seen.load(Ordering::Relaxed)) {
                    end_process("The controller has not answered for 3 minutes.");
                }
                #[cfg(target_os = "macos")]
                crate::macos::memory::check();
            }
        })?;
    crate::vital::spawn("watchdog's sign of life", async move {
        loop {
            signs.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(LOOK).await;
        }
    });
    Ok(())
}

/// How long one step of an executor has run.
#[derive(Default)]
pub(crate) struct StepLimit {
    ticks: u32,
    stopping: u32,
}

impl StepLimit {
    /// Counts one tick; whether the step has taken too long. The time a user has
    /// to sign in is not the step's: it has an end of its own.
    pub(crate) fn exceeded(&mut self, stopping: bool, user_signs_in: bool) -> bool {
        if stopping {
            self.stopping += 1;
        } else if !user_signs_in {
            self.ticks += 1;
        }
        self.ticks >= STEP_TICKS || self.stopping >= STOPPING_TICKS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_silence_without_a_break_is_too_long() {
        let mut silence = Silence::default();
        for _ in 1..SILENT_LOOKS {
            assert!(!silence.too_long(0));
        }
        assert!(!silence.too_long(1));
        for _ in 1..SILENT_LOOKS {
            assert!(!silence.too_long(1));
        }
        assert!(silence.too_long(1));
    }

    #[test]
    fn a_step_has_its_time_and_less_once_it_is_told_to_stop() {
        let ticks = |stopping, signs_in| {
            let mut limit = StepLimit::default();
            (1..=10 * STEP_TICKS).find(|_| limit.exceeded(stopping, signs_in))
        };
        assert_eq!(ticks(false, false), Some(STEP_TICKS));
        assert_eq!(ticks(true, false), Some(STOPPING_TICKS));
        assert_eq!(ticks(false, true), None);
        // A Disconnect does not wait for the user.
        assert_eq!(ticks(true, true), Some(STOPPING_TICKS));
    }
}
