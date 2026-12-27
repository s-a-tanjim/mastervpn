//! A cleanup that tries every step, whichever fails.
use std::{fmt::Display, io};

/// What failed so far.
#[derive(Default)]
pub(super) struct Steps(Vec<String>);

impl Steps {
    /// Notes how the step `name` ended.
    pub(super) fn note(&mut self, name: &str, result: Result<(), impl Display>) {
        if let Err(error) = result {
            self.0.push(format!("{name}: {error}"));
        }
    }

    /// Every failure in one error.
    pub(super) fn finish(self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(self.0.join("; ")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_failure_is_named_and_none_is_success() {
        let mut steps = Steps::default();
        steps.note("guard", io::Result::Ok(()));
        assert!(Steps::default().finish().is_ok());
        steps.note("helpers", Err("one does not end"));
        steps.note("DNS", io::Result::Ok(()));
        steps.note("routes", Err("no answer"));
        assert_eq!(
            steps.finish().unwrap_err().to_string(),
            "helpers: one does not end; routes: no answer"
        );
    }
}
