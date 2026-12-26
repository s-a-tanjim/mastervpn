//! "Block traffic without VPN": the setting and its pause, which the
//! controller keeps and enforces.
use super::{ControllerClient, SystemController, available, controller_status};
use mastervpn_core::model::{ControllerFeature, MAX_LOCKDOWN_PAUSE_SECONDS, RuntimeStatus};
use mastervpn_ipc::{Command, ControllerStatus};

pub(crate) async fn set(enabled: bool, allow_lan: bool) -> Result<RuntimeStatus, String> {
    set_using(enabled, allow_lan, &SystemController).await
}

pub(crate) async fn pause(seconds: u32) -> Result<RuntimeStatus, String> {
    pause_using(seconds, &SystemController).await
}

async fn supported(client: &impl ControllerClient) -> Result<ControllerStatus, String> {
    let status = available(client).await?;
    if !status
        .supported_features
        .contains(&ControllerFeature::Lockdown)
        || status.lockdown.is_none()
    {
        return Err("This controller cannot block traffic without VPN.".into());
    }
    Ok(status)
}

async fn set_using(
    enabled: bool,
    allow_lan: bool,
    client: &impl ControllerClient,
) -> Result<RuntimeStatus, String> {
    supported(client).await?;
    let result = client
        .request(Command::SetLockdown { enabled, allow_lan })
        .await
        .map_err(|error| error.to_string())?;
    Ok(controller_status(Ok(result)))
}

/// `seconds` of 0 ends a pause.
async fn pause_using(
    seconds: u32,
    client: &impl ControllerClient,
) -> Result<RuntimeStatus, String> {
    if seconds > MAX_LOCKDOWN_PAUSE_SECONDS {
        return Err("A pause lasts at most 5 minutes.".into());
    }
    let status = supported(client).await?;
    if !status.lockdown.is_some_and(|lockdown| lockdown.enabled) {
        return Err("Traffic is not blocked.".into());
    }
    let result = client
        .request(Command::PauseLockdown { seconds })
        .await
        .map_err(|error| error.to_string())?;
    Ok(controller_status(Ok(result)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::model::{LockdownStatus, Protocol};
    use mastervpn_ipc::client::ClientError;
    use std::sync::Mutex;

    struct Fake {
        features: Vec<ControllerFeature>,
        lockdown: Mutex<Option<LockdownStatus>>,
        sent: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(lockdown: Option<LockdownStatus>) -> Self {
            Self {
                features: if lockdown.is_some() {
                    ControllerFeature::ALL.to_vec()
                } else {
                    ControllerFeature::CONNECTION.to_vec()
                },
                lockdown: Mutex::new(lockdown),
                sent: Mutex::default(),
            }
        }
    }

    impl ControllerClient for Fake {
        async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
            let mut lockdown = self.lockdown.lock().unwrap();
            match command {
                Command::Status {} => {}
                Command::SetLockdown { enabled, allow_lan } => {
                    self.sent
                        .lock()
                        .unwrap()
                        .push(format!("set {enabled} {allow_lan}"));
                    *lockdown = Some(LockdownStatus {
                        enabled,
                        allow_lan,
                        paused_seconds: None,
                        enforced: true,
                        setting_lost: false,
                    });
                }
                Command::PauseLockdown { seconds } => {
                    self.sent.lock().unwrap().push(format!("pause {seconds}"));
                    if let Some(lockdown) = lockdown.as_mut() {
                        lockdown.paused_seconds = (seconds > 0).then_some(seconds);
                    }
                }
                _ => panic!("unexpected command"),
            }
            Ok(ControllerStatus {
                network_changes: 0,
                version: "test".into(),
                tunnel_available: true,
                supported_protocols: vec![Protocol::WireGuard],
                unavailable_protocols: Vec::new(),
                supported_features: self.features.clone(),
                checks: Vec::new(),
                connection: Default::default(),
                lockdown: lockdown.clone(),
                app_rules: None,
            })
        }
    }

    fn off() -> LockdownStatus {
        LockdownStatus {
            enabled: false,
            allow_lan: false,
            paused_seconds: None,
            enforced: true,
            setting_lost: false,
        }
    }

    #[tokio::test]
    async fn turns_lockdown_on_and_pauses_it_only_where_the_controller_enforces_it() {
        let fake = Fake::new(Some(off()));
        assert_eq!(
            pause_using(60, &fake).await.unwrap_err(),
            "Traffic is not blocked."
        );
        let status = set_using(true, true, &fake).await.unwrap();
        assert!(status.lockdown.as_ref().unwrap().enabled);
        let status = pause_using(300, &fake).await.unwrap();
        assert_eq!(status.lockdown.unwrap().paused_seconds, Some(300));
        assert!(pause_using(301, &fake).await.is_err());
        pause_using(0, &fake).await.unwrap();
        assert_eq!(
            *fake.sent.lock().unwrap(),
            ["set true true", "pause 300", "pause 0"]
        );

        let older = Fake::new(None);
        assert!(set_using(true, false, &older).await.is_err());
        assert!(older.sent.lock().unwrap().is_empty());
    }
}
