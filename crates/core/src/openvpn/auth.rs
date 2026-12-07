//! Validated challenge metadata. The native owner retains the secret cookie.
use super::abi::AuthOffer;
pub use crate::authentication::Challenge;
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthState {
    None,
    Static,
    Dynamic,
    Waiting,
    Invalid,
    Cancelled,
    Consumed,
}

#[derive(Debug, PartialEq, Eq, Error)]
#[error("The authentication challenge record is malformed or unsupported.")]
pub struct AuthError;

pub struct AuthStatus {
    generation: u64,
    state: AuthState,
    challenge: Option<Challenge>,
}

impl AuthStatus {
    /// The caller must bind this generation to its exact native owner, pinned
    /// profile, and authenticated UI session. It is not a transferable permission.
    pub fn read(raw: &AuthOffer) -> Result<Self, AuthError> {
        let state = match raw.state {
            0 => AuthState::None,
            1 => AuthState::Static,
            2 => AuthState::Dynamic,
            3 => AuthState::Waiting,
            4 => AuthState::Invalid,
            5 => AuthState::Cancelled,
            6 => AuthState::Consumed,
            _ => return Err(AuthError),
        };
        let prompted = matches!(state, AuthState::Static | AuthState::Dynamic);
        if raw.prompt_length as usize > raw.prompt.len()
            || raw.echo > 1
            || raw.response_required > 1
            || (matches!(
                state,
                AuthState::Static | AuthState::Dynamic | AuthState::Waiting | AuthState::Invalid
            ) && raw.generation == 0)
        {
            return Err(AuthError);
        }
        let length = raw.prompt_length as usize;
        if raw.prompt[length..].iter().any(|byte| *byte != 0) {
            return Err(AuthError);
        }
        let challenge = if prompted {
            let text = std::str::from_utf8(&raw.prompt[..length]).map_err(|_| AuthError)?;
            if state == AuthState::Static && raw.response_required != 1 {
                return Err(AuthError);
            }
            Some(
                Challenge::new(text, raw.echo != 0, raw.response_required != 0)
                    .map_err(|_| AuthError)?,
            )
        } else {
            if length != 0 || raw.echo != 0 || raw.response_required != 0 {
                return Err(AuthError);
            }
            None
        };
        Ok(Self {
            generation: raw.generation,
            state,
            challenge,
        })
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn state(&self) -> AuthState {
        self.state
    }
    pub fn challenge(&self) -> Option<&Challenge> {
        self.challenge.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(text: &str) -> AuthOffer {
        let mut raw = AuthOffer {
            generation: 1,
            state: 2,
            echo: 1,
            response_required: 1,
            prompt_length: text.len() as u32,
            ..Default::default()
        };
        raw.prompt[..text.len()].copy_from_slice(text.as_bytes());
        raw
    }

    #[test]
    fn unicode_prompt_is_owned_and_limited_to_display_metadata() {
        let mut raw = offer("Enter code · 確認");
        let status = AuthStatus::read(&raw).unwrap();
        raw.prompt.fill(0);
        assert_eq!(status.generation(), 1);
        assert_eq!(status.state(), AuthState::Dynamic);
        let challenge = status.challenge().unwrap();
        assert_eq!(challenge.prompt(), "Enter code · 確認");
        assert!(challenge.echo() && challenge.response_required());
    }

    #[test]
    fn rejects_controls_direction_overrides_and_invalid_utf8() {
        for text in [
            "",
            "line\nbreak",
            "nul\0byte",
            "\u{7f}",
            "\u{85}",
            "\u{200f}",
            "\u{2028}",
            "\u{202e}",
            "\u{2067}",
        ] {
            assert!(AuthStatus::read(&offer(text)).is_err());
        }
        let mut raw = offer("x");
        raw.prompt[0] = 0xff;
        assert!(AuthStatus::read(&raw).is_err());
    }

    #[test]
    fn validates_counts_flags_generations_and_hidden_bytes() {
        for mutate in [
            |r: &mut AuthOffer| r.prompt_length = 1025,
            |r: &mut AuthOffer| r.echo = 2,
            |r: &mut AuthOffer| r.response_required = 2,
            |r: &mut AuthOffer| r.generation = 0,
            |r: &mut AuthOffer| r.state = 7,
            |r: &mut AuthOffer| r.prompt[1023] = 1,
        ] {
            let mut raw = offer("Code");
            mutate(&mut raw);
            assert!(AuthStatus::read(&raw).is_err());
        }
        assert!(AuthStatus::read(&offer(&"a".repeat(1024))).is_ok());
    }

    #[test]
    fn terminal_states_have_no_prompt_or_flags() {
        for state in [0, 3, 4, 5, 6] {
            let mut raw = AuthOffer {
                state,
                generation: 2,
                ..Default::default()
            };
            assert!(AuthStatus::read(&raw).unwrap().challenge().is_none());
            raw.echo = 1;
            assert!(AuthStatus::read(&raw).is_err());
            raw.echo = 0;
            raw.prompt[0] = b'x';
            assert!(AuthStatus::read(&raw).is_err());
        }
        assert_eq!(
            AuthStatus::read(&AuthOffer::default()).unwrap().state(),
            AuthState::None
        );
    }

    #[test]
    fn static_requires_response_but_dynamic_can_be_acknowledgement_only() {
        let mut raw = offer("Approve sign-in");
        raw.response_required = 0;
        assert!(
            !AuthStatus::read(&raw)
                .unwrap()
                .challenge()
                .unwrap()
                .response_required()
        );
        raw.state = 1;
        assert!(AuthStatus::read(&raw).is_err());
        raw.response_required = 1;
        assert_eq!(AuthStatus::read(&raw).unwrap().state(), AuthState::Static);
    }
}
