//! Bounded, untrusted prompt metadata shared by profile and runtime authentication.
use thiserror::Error;
use zeroize::Zeroizing;

pub(crate) const CHALLENGE_LIFETIME: std::time::Duration = std::time::Duration::from_secs(120);

impl crate::model::AuthenticationPrompt {
    /// Revalidate the controller's display metadata before exposing it to the UI.
    pub fn validate_for(&self, session_id: &str) -> Result<(), ChallengeError> {
        if self.session_id != session_id
            || [&self.session_id, &self.challenge_id]
                .into_iter()
                .any(|id| !uuid::Uuid::parse_str(id).is_ok_and(|id| !id.is_nil()))
            || self.expires_in_millis == 0
            || u128::from(self.expires_in_millis) > CHALLENGE_LIFETIME.as_millis()
        {
            return Err(ChallengeError);
        }
        Challenge::new(&self.prompt, self.echo, self.response_required).map(|_| ())
    }
}

/// Whether text from a profile or a server can be shown as one line that reads
/// as written: no control characters, line separators or bidirectional
/// controls.
pub fn displayable(text: &str) -> bool {
    !text.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

#[derive(Debug, PartialEq, Eq, Error)]
#[error("The authentication prompt is malformed or unsupported.")]
pub struct ChallengeError;

/// Deliberately lacks Debug/Serialize: a prompt can contain personal information.
#[derive(Clone)]
pub struct Challenge {
    prompt: Zeroizing<String>,
    echo: bool,
    response_required: bool,
}

impl Challenge {
    pub fn new(prompt: &str, echo: bool, response_required: bool) -> Result<Self, ChallengeError> {
        if prompt.is_empty() || prompt.len() > 1024 || !displayable(prompt) {
            return Err(ChallengeError);
        }
        Ok(Self {
            prompt: prompt.to_owned().into(),
            echo,
            response_required,
        })
    }
    pub(crate) fn from_profile(prompt: &str, echo: bool) -> Result<Self, ChallengeError> {
        Self::new(prompt, echo, true)
    }
    pub fn prompt(&self) -> &str {
        &self.prompt
    }
    pub fn echo(&self) -> bool {
        self.echo
    }
    pub fn response_required(&self) -> bool {
        self.response_required
    }
}
