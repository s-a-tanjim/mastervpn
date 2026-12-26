use super::*;
use mastervpn_core::{
    connection::model::{ConnectionSnapshot, SessionIdentity},
    model::Protocol,
};
use std::sync::Mutex;

struct Fake {
    snapshot: ConnectionSnapshot,
    prompt: AuthenticationPrompt,
    protocols: Vec<Protocol>,
    calls: Mutex<Vec<&'static str>>,
    lost_reply: bool,
}
impl Fake {
    fn new() -> Self {
        let session_id = Uuid::new_v4().to_string();
        Self {
            snapshot: ConnectionSnapshot {
                phase: ConnectionPhase::AwaitingAuthentication,
                session: Some(SessionIdentity {
                    id: session_id.clone(),
                    profile_id: Uuid::new_v4().to_string(),
                    profile_revision: 3,
                }),
                ..Default::default()
            },
            prompt: AuthenticationPrompt {
                session_id,
                challenge_id: Uuid::new_v4().to_string(),
                prompt: "Private prompt".to_owned().into(),
                echo: false,
                response_required: true,
                expires_in_millis: 1000,
            },
            protocols: vec![Protocol::OpenVPN],
            calls: Mutex::new(vec![]),
            lost_reply: false,
        }
    }
    fn input(&self) -> AuthenticationResponse {
        AuthenticationResponse {
            session_id: self.prompt.session_id.clone(),
            challenge_id: self.prompt.challenge_id.clone(),
            response: "synthetic-answer".to_owned().into(),
        }
    }
}
impl ControllerClient for Fake {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        match command {
            Command::Status {} => self.calls.lock().unwrap().push("status"),
            Command::AnswerAuthentication {
                session_id,
                challenge_id,
                response,
            } => {
                assert_eq!(session_id, self.prompt.session_id);
                assert_eq!(challenge_id, self.prompt.challenge_id);
                assert_eq!(response.as_str(), "synthetic-answer");
                self.calls.lock().unwrap().push("answer");
                if self.lost_reply {
                    return Err(ClientError::Timeout);
                }
            }
            _ => panic!("unexpected command"),
        }
        Ok(ControllerStatus {
            network_changes: 0,
            version: "test".into(),
            tunnel_available: true,
            supported_protocols: self.protocols.clone(),
            unavailable_protocols: Vec::new(),
            supported_features: Vec::new(),
            checks: vec![],
            connection: self.snapshot.clone(),
            lockdown: None,
            app_rules: None,
        })
    }
    async fn authentication(
        &self,
        session_id: String,
    ) -> Result<AuthenticationPrompt, ClientError> {
        assert_eq!(session_id, self.snapshot.session.as_ref().unwrap().id);
        self.calls.lock().unwrap().push("prompt");
        Ok(self.prompt.clone())
    }
}

#[test]
fn authentication_commands_respect_build_gate_and_use_controller_owned_identity() {
    tauri::async_runtime::block_on(async {
        let mut client = Fake::new();
        let result = prompt_using(client.prompt.session_id.clone(), &client).await;
        if !ENABLED {
            assert!(result.is_err());
            assert!(answer_using(client.input(), &client).await.is_err());
            assert!(client.calls.lock().unwrap().is_empty());
            return;
        }
        assert_eq!(result.unwrap().prompt.as_str(), "Private prompt");
        assert_eq!(*client.calls.lock().unwrap(), ["status", "prompt"]);
        for phase in [
            ConnectionPhase::AwaitingAuthentication,
            ConnectionPhase::Authenticating,
            ConnectionPhase::Connected,
        ] {
            client.snapshot.phase = phase;
            client.calls.lock().unwrap().clear();
            let result = answer_using(client.input(), &client).await.unwrap();
            assert_eq!(result.connection.unwrap().phase, phase);
            assert_eq!(*client.calls.lock().unwrap(), ["status", "answer"]);
        }
        client.lost_reply = true;
        client.calls.lock().unwrap().clear();
        assert!(answer_using(client.input(), &client).await.is_err());
        assert_eq!(
            *client.calls.lock().unwrap(),
            ["status", "answer"],
            "a lost acknowledgement must never automatically resubmit a response"
        );
    });
}

#[test]
fn invalid_identity_metadata_and_response_are_refused_without_secret_replay() {
    tauri::async_runtime::block_on(async {
        if !ENABLED {
            return;
        }
        for change in [
            |c: &mut Fake| c.protocols = vec![Protocol::WireGuard],
            |c: &mut Fake| c.snapshot.session = None,
            |c: &mut Fake| c.snapshot.phase = ConnectionPhase::Connected,
            |c: &mut Fake| c.prompt.prompt.push('\u{202e}'),
            |c: &mut Fake| c.prompt.expires_in_millis = 0,
            |c: &mut Fake| c.prompt.challenge_id = "bad-token".into(),
        ] {
            let mut client = Fake::new();
            change(&mut client);
            assert!(
                prompt_using(client.prompt.session_id.clone(), &client)
                    .await
                    .is_err()
            );
            assert!(!client.calls.lock().unwrap().contains(&"answer"));
        }
        let client = Fake::new();
        for change in [
            |i: &mut AuthenticationResponse| i.session_id = Uuid::new_v4().to_string(),
            |i: &mut AuthenticationResponse| i.challenge_id = "not-a-token".into(),
            |i: &mut AuthenticationResponse| i.response = "x".repeat(4097).into(),
            |i: &mut AuthenticationResponse| i.response.push('\0'),
        ] {
            let mut input = client.input();
            change(&mut input);
            assert!(answer_using(input, &client).await.is_err());
        }
        assert!(!client.calls.lock().unwrap().contains(&"answer"));
        let json = serde_json::json!({ "sessionId": client.prompt.session_id, "challengeId": client.prompt.challenge_id, "response": "secret", "cookie": "forbidden" });
        assert!(serde_json::from_value::<AuthenticationResponse>(json).is_err());
    });
}
