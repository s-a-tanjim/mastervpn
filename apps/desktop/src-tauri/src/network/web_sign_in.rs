//! Opens the page of an OpenVPN web sign-in in the user's browser, once the
//! controller lets the browser reach it. Only a press of the button gets here.
use super::*;
use mastervpn_core::openvpn::web_sign_in::SignInPage;

pub(crate) async fn open(
    state: SharedState,
    session_id: String,
    host: String,
    approve: bool,
) -> Result<(), String> {
    let browser = crate::links::open;
    open_using(state, session_id, host, approve, &SystemController, browser).await
}

async fn open_using(
    state: SharedState,
    session_id: String,
    host: String,
    approve: bool,
    client: &impl ControllerClient,
    browser: impl FnOnce(&str) -> Result<(), ()>,
) -> Result<(), String> {
    let status = openvpn::capable(client).await?;
    authentication::session(&status, &session_id)?;
    let url = client
        .open_sign_in(session_id, host.clone(), approve)
        .await
        .map_err(|error| error.to_string())?;
    // Whatever answered, only an https page of the host shown is opened.
    let page = SignInPage::from_url(&url)
        .ok()
        .filter(|page| page.host() == host)
        .ok_or_else(|| ClientError::InvalidResponse.to_string())?;
    if let Some(session) = status.connection.session.filter(|_| approve) {
        // When this fails, the next sign-in asks again.
        let _ = access(state, move |state| {
            state.profiles.approve_sign_in(&session.profile_id, &host)
        })
        .await;
    }
    browser(page.url()).map_err(|()| "The browser could not be opened.".to_owned())
}

#[cfg(test)]
mod tests;
