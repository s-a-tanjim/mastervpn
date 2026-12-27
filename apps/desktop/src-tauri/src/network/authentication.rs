use super::*;
use mastervpn_core::model::{AuthenticationPrompt, AuthenticationResponse};

pub(super) fn session(status: &ControllerStatus, id: &str) -> Result<(), String> {
    if !Uuid::parse_str(id).is_ok_and(|id| !id.is_nil())
        || status
            .connection
            .session
            .as_ref()
            .is_none_or(|session| session.id != id)
    {
        return Err(ClientError::StaleSession.to_string());
    }
    Ok(())
}

pub(crate) async fn prompt(session_id: String) -> Result<AuthenticationPrompt, String> {
    prompt_using(session_id, &SystemController).await
}

async fn prompt_using(
    session_id: String,
    client: &impl ControllerClient,
) -> Result<AuthenticationPrompt, String> {
    let status = openvpn::capable(client).await?;
    session(&status, &session_id)?;
    if status.connection.phase != ConnectionPhase::AwaitingAuthentication {
        return Err(ClientError::StaleChallenge.to_string());
    }
    let prompt = client
        .authentication(session_id.clone())
        .await
        .map_err(|error| error.to_string())?;
    prompt
        .validate_for(&session_id)
        .map_err(|error| error.to_string())?;
    Ok(prompt)
}

pub(crate) async fn answer(input: AuthenticationResponse) -> Result<RuntimeStatus, String> {
    answer_using(input, &SystemController).await
}

async fn answer_using(
    input: AuthenticationResponse,
    client: &impl ControllerClient,
) -> Result<RuntimeStatus, String> {
    let status = openvpn::capable(client).await?;
    session(&status, &input.session_id)?;
    if !Uuid::parse_str(&input.challenge_id).is_ok_and(|id| !id.is_nil()) {
        return Err(ClientError::StaleChallenge.to_string());
    }
    if input.response.len() > 4096 || input.response.contains('\0') {
        return Err(ClientError::InvalidAuthenticationResponse.to_string());
    }
    // The manager owns consumption, expiry and duplicate acknowledgements. An
    // accepted reply can already be authenticating/connected when its retry arrives.
    let result = client
        .request(Command::AnswerAuthentication {
            session_id: input.session_id,
            challenge_id: input.challenge_id,
            response: input.response,
        })
        .await
        .map_err(|error| error.to_string())?;
    Ok(controller_status(Ok(result)))
}

#[cfg(test)]
mod tests;
