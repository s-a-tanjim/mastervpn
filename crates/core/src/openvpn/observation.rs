//! Validated native observations. Establishment still requires the owning host's
//! independent TUN, route, DNS, and firewall verification.
use super::abi::Snapshot;
use crate::connection::{CounterSample, model::FailureCode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnginePhase {
    Ready,
    Running,
    Finished,
    Cancelled,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("The native connection observation is inconsistent or unsupported.")]
pub struct ObservationError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineObservation {
    phase: EnginePhase,
    connected: bool,
    generation: u64,
    statistics: Option<CounterSample>,
    failure: Option<FailureCode>,
}

impl EngineObservation {
    pub fn compile(value: &Snapshot) -> Result<Self, ObservationError> {
        let phase = match value.phase {
            0 => EnginePhase::Ready,
            1 => EnginePhase::Running,
            2 => EnginePhase::Finished,
            3 => EnginePhase::Cancelled,
            4 => EnginePhase::Failed,
            _ => return Err(ObservationError),
        };
        let failure = match value.failure {
            0 => None,
            1 => Some(FailureCode::Transport),
            2 => Some(FailureCode::AuthenticationRejected),
            3 => Some(FailureCode::CertificateRejected),
            4 => Some(FailureCode::UnsupportedConfiguration),
            5 => Some(FailureCode::PolicyVerificationFailed),
            6 => Some(FailureCode::EngineFailed),
            7 => Some(FailureCode::PeerUnreachable),
            8 => Some(FailureCode::ProxyUnreachable),
            9 => Some(FailureCode::ProxyAuthenticationRejected),
            10 => Some(FailureCode::ProxyRefused),
            11 => Some(FailureCode::ServerSettingsChanged),
            12 => Some(FailureCode::SignInTimedOut),
            13 => Some(FailureCode::SignInRejected),
            _ => return Err(ObservationError),
        };
        if value.event > 6
            || value.reserved != 0
            || value.stats_available > 1
            || value.connected > 1
            || (phase == EnginePhase::Ready
                && (value.connection_generation != 0 || failure.is_some()))
            || (value.connected == 1
                && (phase != EnginePhase::Running
                    || value.connection_generation == 0
                    || failure.is_some()))
        {
            return Err(ObservationError);
        }
        Ok(Self {
            phase,
            connected: value.connected == 1,
            generation: value.connection_generation,
            failure,
            // ClientAPI::tun_stats already reverses Core's device I/O counters
            // into application-facing receive/send directions (ovpncli.cpp).
            statistics: (value.stats_available == 1).then_some(CounterSample {
                received_bytes: value.tun_bytes_in,
                sent_bytes: value.tun_bytes_out,
                handshake: None,
                latency: None,
                direct: None,
            }),
        })
    }
    pub fn phase(self) -> EnginePhase {
        self.phase
    }
    pub fn connected(self) -> bool {
        self.connected
    }
    pub fn generation(self) -> u64 {
        self.generation
    }
    pub fn statistics(self) -> Option<CounterSample> {
        self.statistics
    }
    pub fn failure(self) -> Option<FailureCode> {
        self.failure
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_are_typed_even_after_progress_and_reject_inconsistent_records() {
        let causes = [
            FailureCode::Transport,
            FailureCode::AuthenticationRejected,
            FailureCode::CertificateRejected,
            FailureCode::UnsupportedConfiguration,
            FailureCode::PolicyVerificationFailed,
            FailureCode::EngineFailed,
            FailureCode::PeerUnreachable,
            FailureCode::ProxyUnreachable,
            FailureCode::ProxyAuthenticationRejected,
            FailureCode::ProxyRefused,
            FailureCode::ServerSettingsChanged,
            FailureCode::SignInTimedOut,
            FailureCode::SignInRejected,
        ];
        for (index, expected) in causes.into_iter().enumerate() {
            for phase in [1, 2, 3, 4] {
                let value = Snapshot {
                    phase,
                    event: 1,
                    failure: index as u32 + 1,
                    ..Default::default()
                };
                assert_eq!(
                    EngineObservation::compile(&value).unwrap().failure(),
                    Some(expected)
                );
            }
        }
        for value in [
            Snapshot {
                phase: 1,
                failure: 14,
                ..Default::default()
            },
            Snapshot {
                phase: 1,
                reserved: 1,
                ..Default::default()
            },
            Snapshot {
                failure: 1,
                ..Default::default()
            },
            Snapshot {
                phase: 1,
                failure: 2,
                connected: 1,
                connection_generation: 1,
                ..Default::default()
            },
        ] {
            assert_eq!(EngineObservation::compile(&value), Err(ObservationError));
        }
    }
    #[test]
    fn validates_state_and_keeps_full_precision_host_direction_counters() {
        let valid = Snapshot {
            phase: 1,
            connected: 1,
            connection_generation: 1,
            stats_available: 1,
            tun_bytes_in: u64::MAX,
            tun_bytes_out: 42,
            ..Default::default()
        };
        let observation = EngineObservation::compile(&valid).unwrap();
        assert!(observation.connected());
        assert_eq!(
            observation.statistics().unwrap(),
            CounterSample {
                received_bytes: u64::MAX,
                sent_bytes: 42,
                handshake: None,
                latency: None,
                direct: None,
            }
        );
        let without_stats = EngineObservation::compile(&Snapshot {
            stats_available: 0,
            ..valid
        })
        .unwrap();
        assert!(without_stats.connected());
        assert_eq!(without_stats.statistics(), None);
        for invalid in [
            Snapshot { phase: 7, ..valid },
            Snapshot { event: 7, ..valid },
            Snapshot {
                connected: 2,
                ..valid
            },
            Snapshot {
                stats_available: 2,
                ..valid
            },
            Snapshot {
                connection_generation: 0,
                ..valid
            },
            Snapshot { phase: 2, ..valid },
            Snapshot { phase: 3, ..valid },
            Snapshot { phase: 4, ..valid },
            Snapshot {
                phase: 0,
                connected: 0,
                ..valid
            },
        ] {
            assert_eq!(EngineObservation::compile(&invalid), Err(ObservationError));
        }
        let stopped = EngineObservation::compile(&Snapshot {
            phase: 2,
            connected: 0,
            ..valid
        })
        .unwrap();
        assert!(!stopped.connected());
        assert_eq!(stopped.generation(), 1);
        assert_eq!(stopped.phase(), EnginePhase::Finished);
    }
}
